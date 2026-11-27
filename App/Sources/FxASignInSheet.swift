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
        Coordinator(
            mode: mode,
            isLoading: $isLoading,
            currentHost: $currentHost,
            onComplete: onComplete,
            onError: onError
        )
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
        private let mode: SignInMode
        private let isLoading: Binding<Bool>
        private let currentHost: Binding<String>
        private let onComplete: (String, String, FxAPendingOAuthFlow) -> Void
        private let onError: (String) -> Void

        private var pendingFlow: FxAPendingOAuthFlow?
        private var isPairingV2 = false
        private var completed = false

        init(
            mode: SignInMode,
            isLoading: Binding<Bool>,
            currentHost: Binding<String>,
            onComplete: @escaping (String, String, FxAPendingOAuthFlow) -> Void,
            onError: @escaping (String) -> Void
        ) {
            self.mode = mode
            self.isLoading = isLoading
            self.currentHost = currentHost
            self.onComplete = onComplete
            self.onError = onError
        }

        @MainActor
        func startFlow(in webView: WKWebView) {
            do {
                let flow = try FxAPendingOAuthFlow(scopes: [FxAScope.profile, FxAScope.oldSync])
                pendingFlow = flow
                switch mode {
                case .email:
                    let url = try flow.authorizationURL(config: .firefoxIOS)
                    webView.load(URLRequest(url: url))
                case .pairing(let scannedURL):
                    let (url, isV2) = try flow.pairingWebViewURL(from: scannedURL, config: .firefoxIOS)
                    isPairingV2 = isV2
                    webView.load(URLRequest(url: url))
                }
            } catch {
                onError(error.localizedDescription)
            }
        }

        // MARK: - WKNavigationDelegate

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            isLoading.wrappedValue = true
        }

        func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
            currentHost.wrappedValue = webView.url?.host ?? ""
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            isLoading.wrappedValue = false
            currentHost.wrappedValue = webView.url?.host ?? ""
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            isLoading.wrappedValue = false
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
                return
            }
            onError(error.localizedDescription)
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            isLoading.wrappedValue = false
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorCancelled {
                return
            }
            onError(error.localizedDescription)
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
            if url.absoluteString.hasPrefix(FxAConfig.firefoxIOS.redirectURI) {
                decisionHandler(.cancel)
                return
            }

            let isMainFrame = navigationAction.targetFrame?.isMainFrame ?? true
            if isMainFrame {
                guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
                      components.scheme?.lowercased() == "https",
                      components.port == nil,
                      components.user == nil,
                      components.password == nil,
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
            let expectedHost = FxAConfig.firefoxIOS.contentServerURL.host?.lowercased()
            let expectedPort = FxAConfig.firefoxIOS.contentServerURL.port ?? 0
            guard origin.`protocol` == "https",
                  origin.host.lowercased() == expectedHost,
                  origin.port == expectedPort else {
                return
            }

            guard let body = message.body as? [String: Any],
                  let detail = body["detail"] as? [String: Any],
                  detail["id"] as? String == "account_updates",
                  let msg = detail["message"] as? [String: Any],
                  let command = msg["command"] as? String else {
                return
            }

            let messageID = parseMessageID(msg["messageId"])
            let senderFrame = message.frameInfo

            switch command {
            case "fxaccounts:fxa_status":
                guard let messageID else { return }
                let payload: [String: Any] = [
                    "capabilities": [
                        "choose_what_to_sync": false,
                        "pairingVersion": 2,
                        "engines": ["tabs"],
                    ]
                ]
                sendReply(to: webView, in: senderFrame, messageID: messageID, command: command, data: payload)

            case "fxaccounts:can_link_account":
                guard let messageID else { return }
                sendReply(to: webView, in: senderFrame, messageID: messageID, command: command, data: ["ok": true])

            case "fxaccounts:pair_oauth_start":
                guard let messageID else { return }
                if isPairingV2, let flow = pendingFlow {
                    sendReply(
                        to: webView,
                        in: senderFrame,
                        messageID: messageID,
                        command: command,
                        data: flow.pairingStartParameters
                    )
                } else {
                    sendReply(
                        to: webView,
                        in: senderFrame,
                        messageID: messageID,
                        command: command,
                        data: ["error": ["message": "Pairing OAuth flow is not active."]]
                    )
                }

            case "fxaccounts:oauth_login":
                guard !completed,
                      let data = msg["data"] as? [String: Any],
                      let code = data["code"] as? String,
                      let state = data["state"] as? String,
                      let flow = pendingFlow else {
                    return
                }
                completed = true
                onComplete(code, state, flow)

            default:
                // Ignore unknown commands rather than echoing untrusted command names back into JS.
                break
            }
        }

        private func parseMessageID(_ value: Any?) -> Int? {
            if let intValue = value as? Int { return intValue }
            if let stringValue = value as? String { return Int(stringValue) }
            return nil
        }

        private func sendReply(
            to webView: WKWebView,
            in frame: WKFrameInfo,
            messageID: Int,
            command: String,
            data: [String: Any]
        ) {
            let envelope: [String: Any] = [
                "id": "account_updates",
                "message": [
                    "messageId": messageID,
                    "command": command,
                    "data": data,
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
                in: frame,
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
