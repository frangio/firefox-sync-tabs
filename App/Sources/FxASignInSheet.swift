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
            .navigationTitle(titleText)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
    }

    private var titleText: String {
        switch mode {
        case .email: return currentHost
        case .pairing: return "Pair with Firefox"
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
            if let host = webView.url?.host {
                currentHost.wrappedValue = host
            }
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            isLoading.wrappedValue = false
            if let host = webView.url?.host {
                currentHost.wrappedValue = host
            }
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

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            if let url = navigationAction.request.url,
               url.absoluteString.hasPrefix(FxAConfig.firefoxIOS.redirectURI) {
                decisionHandler(.cancel)
                return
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
            guard origin.`protocol` == "https",
                  origin.host.lowercased() == expectedHost else {
                return
            }

            guard let body = message.body as? [String: Any],
                  let detail = body["detail"] as? [String: Any],
                  let msg = detail["message"] as? [String: Any],
                  let command = msg["command"] as? String else {
                return
            }

            let messageID = parseMessageID(msg["messageId"])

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
                sendReply(to: webView, messageID: messageID, command: command, data: payload)

            case "fxaccounts:can_link_account":
                guard let messageID else { return }
                sendReply(to: webView, messageID: messageID, command: command, data: ["ok": true])

            case "fxaccounts:pair_oauth_start":
                guard let messageID else { return }
                if isPairingV2, let flow = pendingFlow {
                    sendReply(to: webView, messageID: messageID, command: command, data: flow.pairingStartParameters)
                } else {
                    sendReply(
                        to: webView,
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
                if let messageID {
                    sendReply(
                        to: webView,
                        messageID: messageID,
                        command: command,
                        data: ["error": "Unrecognized FxAccountsWebChannel command: \(command)"]
                    )
                }
            }
        }

        private func parseMessageID(_ value: Any?) -> Int? {
            if let intValue = value as? Int { return intValue }
            if let stringValue = value as? String { return Int(stringValue) }
            return nil
        }

        private func sendReply(to webView: WKWebView, messageID: Int, command: String, data: [String: Any]) {
            guard JSONSerialization.isValidJSONObject(data),
                  let jsonData = try? JSONSerialization.data(withJSONObject: data),
                  let jsonString = String(data: jsonData, encoding: .utf8) else {
                return
            }

            let script = """
            (function() {
                var msg = {
                    id: "account_updates",
                    message: {
                        messageId: \(messageID),
                        command: "\(command)",
                        data: \(jsonString)
                    }
                };
                window.dispatchEvent(new CustomEvent('WebChannelMessageToContent', {
                    detail: JSON.stringify(msg)
                }));
            })();
            """
            webView.evaluateJavaScript(script, completionHandler: nil)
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
