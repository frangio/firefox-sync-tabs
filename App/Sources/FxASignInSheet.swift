import FirefoxSyncCore
import SwiftUI
import WebKit

struct FxASignInSheet: View {
    let mode: SignInMode
    let onComplete: (String, String, FxAPendingOAuthFlow) -> Void
    let onError: (String) -> Void
    let onCancel: () -> Void

    @State private var isLoading = true
    @State private var currentHost: String = "accounts.firefox.com"

    var body: some View {
        NavigationStack {
            ZStack {
                FxAWebView(
                    mode: mode,
                    isLoading: $isLoading,
                    currentHost: $currentHost,
                    onComplete: onComplete,
                    onError: onError
                )
                .ignoresSafeArea(edges: .bottom)

                if isLoading {
                    ProgressView("Loading Mozilla Accounts…")
                        .padding(16)
                        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
                }
            }
            .navigationTitle(currentHost)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
    }
}

private struct FxAWebView: UIViewRepresentable {
    let mode: SignInMode
    @Binding var isLoading: Bool
    @Binding var currentHost: String
    let onComplete: (String, String, FxAPendingOAuthFlow) -> Void
    let onError: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIView(context: Context) -> WKWebView {
        let controller = WKUserContentController()
        let bridgeScript = """
        (function() {
            "use strict";
            function handleAccountsCommand(evt) {
                webkit.messageHandlers.accountsCommandHandler.postMessage({
                    type: evt.type,
                    detail: evt.detail
                });
            }
            window.addEventListener("WebChannelMessageToChrome", handleAccountsCommand);
        })();
        """
        controller.addUserScript(
            WKUserScript(source: bridgeScript, injectionTime: .atDocumentStart, forMainFrameOnly: true)
        )
        controller.add(WeakScriptMessageHandler(delegate: context.coordinator), name: "accountsCommandHandler")

        let configuration = WKWebViewConfiguration()
        configuration.userContentController = controller
        configuration.websiteDataStore = .nonPersistent()

        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.allowsLinkPreview = false
        webView.scrollView.bounces = false

        context.coordinator.startFlow(in: webView)
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate, WKScriptMessageHandler {
        private let parent: FxAWebView
        private var pendingFlow: FxAPendingOAuthFlow?
        private var isPairingV2 = false
        private var completed = false

        init(_ parent: FxAWebView) {
            self.parent = parent
        }

        @MainActor
        func startFlow(in webView: WKWebView) {
            do {
                let flow = try FxAPendingOAuthFlow()
                pendingFlow = flow
                switch parent.mode {
                case .email:
                    webView.load(URLRequest(url: flow.authorizationURL()))
                case .pairing(let scannedURL):
                    let (url, isV2) = try flow.pairingWebViewURL(from: scannedURL)
                    isPairingV2 = isV2
                    webView.load(URLRequest(url: url))
                }
            } catch {
                parent.onError(error.localizedDescription)
            }
        }

        // MARK: - WKNavigationDelegate

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            parent.isLoading = true
        }

        func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
            parent.currentHost = webView.url?.host ?? ""
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            parent.isLoading = false
            parent.currentHost = webView.url?.host ?? ""
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            navigationFailed(error)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            navigationFailed(error)
        }

        private func navigationFailed(_ error: Error) {
            parent.isLoading = false
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
                return
            }
            parent.onError(error.localizedDescription)
        }

        private static let allowedSignInHosts: Set<String> = [
            "accounts.firefox.com",
            "accounts.google.com",
            "appleid.apple.com",
        ]

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            guard let url = navigationAction.request.url else {
                decisionHandler(.cancel)
                return
            }
            if url.absoluteString.hasPrefix(FxAConfig.redirectURI) {
                decisionHandler(.cancel)
                return
            }

            let isMainFrame = navigationAction.targetFrame?.isMainFrame ?? true
            if isMainFrame {
                guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
                      components.isWebURL(),
                      components.port == nil,
                      let host = components.host?.lowercased(),
                      Self.allowedSignInHosts.contains(host) else {
                    decisionHandler(.cancel)
                    return
                }
            }

            decisionHandler(.allow)
        }

        // MARK: - WKScriptMessageHandler

        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            guard message.name == "accountsCommandHandler",
                  message.frameInfo.isMainFrame,
                  let webView = message.webView else {
                return
            }

            let origin = message.frameInfo.securityOrigin
            let expectedHost = FxAConfig.contentServerURL.host?.lowercased()
            let expectedPort = FxAConfig.contentServerURL.port ?? 0
            guard origin.`protocol` == "https",
                  origin.host.lowercased() == expectedHost,
                  origin.port == expectedPort else {
                return
            }

            guard let webChannelMessage = FxAWebChannelMessage.parse(scriptMessageBody: message.body) else {
                return
            }

            let reply: (messageID: Int, command: String, data: [String: Any])
            switch webChannelMessage {
            case .fxaStatus(let messageID):
                let capabilities: [String: Any] = [
                    "choose_what_to_sync": false,
                    "pairingVersion": 2,
                    "engines": ["tabs"],
                ]
                reply = (messageID, "fxaccounts:fxa_status", ["capabilities": capabilities])

            case .canLinkAccount(let messageID):
                reply = (messageID, "fxaccounts:can_link_account", ["ok": true])

            case .pairOAuthStart(let messageID):
                let parameters: [String: Any]? = isPairingV2 ? pendingFlow?.pairingStartParameters : nil
                reply = (
                    messageID,
                    "fxaccounts:pair_oauth_start",
                    parameters ?? ["error": ["message": "Pairing OAuth flow is not active."]]
                )

            case .oauthLogin(let code, let state):
                if !completed, let flow = pendingFlow {
                    completed = true
                    parent.onComplete(code, state, flow)
                }
                return
            }

            let envelope: [String: Any] = [
                "id": "account_updates",
                "message": [
                    "messageId": reply.messageID,
                    "command": reply.command,
                    "data": reply.data,
                ],
            ]
            guard JSONSerialization.isValidJSONObject(envelope),
                  let jsonData = try? JSONSerialization.data(withJSONObject: envelope),
                  let jsonString = String(data: jsonData, encoding: .utf8) else {
                return
            }

            // Pass the serialized envelope via structured JS arguments bound to the requesting frame
            // rather than interpolating command or payload strings into JS source.
            let script = """
            window.dispatchEvent(new CustomEvent('WebChannelMessageToContent', {
                detail: payload
            }));
            """
            webView.callAsyncJavaScript(
                script,
                arguments: ["payload": jsonString],
                in: message.frameInfo,
                in: .page,
                completionHandler: nil
            )
        }
    }
}

private final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    weak var delegate: WKScriptMessageHandler?

    init(delegate: WKScriptMessageHandler) {
        self.delegate = delegate
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        delegate?.userContentController(userContentController, didReceive: message)
    }
}
