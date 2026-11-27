import FirefoxSyncCore
import Foundation
import SwiftUI

enum SignInMode: Identifiable {
    case email
    case pairing(URL)

    var id: String {
        switch self {
        case .email: return "email"
        case .pairing(let url): return "pairing-\(url.absoluteString)"
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    @Published var credentials: FxAAccountCredentials?
    @Published var devices: [SyncedDeviceTabs] = []
    @Published var isLoadingTabs = false
    @Published var isCompletingSignIn = false
    @Published var errorMessage: String?
    @Published var lastSyncedAt: Date?
    @Published var searchText = ""
    @Published var selectedDeviceID: String?
    @Published var activeSignInMode: SignInMode?
    @Published var isShowingQRScanner = false
    @Published var isDemoMode = false

    private let client = FirefoxSyncClient()
    private let store = KeychainCredentialsStore()

    init() {
        if ProcessInfo.processInfo.arguments.contains("--demo") {
            enableDemoData()
            return
        }
        do {
            credentials = try store.load()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    var isSignedIn: Bool {
        credentials != nil || isDemoMode
    }

    var filteredDevices: [SyncedDeviceTabs] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return devices }
        return devices.compactMap { device in
            let matches = device.tabs.filter { tab in
                tab.displayTitle.localizedCaseInsensitiveContains(query) ||
                tab.url.absoluteString.localizedCaseInsensitiveContains(query) ||
                (tab.tabGroupName?.localizedCaseInsensitiveContains(query) ?? false)
            }
            guard !matches.isEmpty else { return nil }
            return SyncedDeviceTabs(
                id: device.id,
                clientName: device.clientName,
                modifiedAt: device.modifiedAt,
                tabs: matches
            )
        }
    }

    var totalTabCount: Int {
        devices.reduce(0) { $0 + $1.tabs.count }
    }

    func startEmailSignIn() {
        errorMessage = nil
        activeSignInMode = .email
    }

    func startQRPairing() {
        errorMessage = nil
        isShowingQRScanner = true
    }

    func handleScannedPairingURL(_ url: URL) {
        isShowingQRScanner = false
        guard url.host?.lowercased() == FxAConfig.firefoxIOS.contentServerURL.host?.lowercased() else {
            errorMessage = "That QR code isn't a Mozilla Accounts pairing code (accounts.firefox.com)."
            return
        }
        activeSignInMode = .pairing(url)
    }

    func completeSignIn(code: String, state: String, pendingFlow: FxAPendingOAuthFlow) async {
        activeSignInMode = nil
        isCompletingSignIn = true
        errorMessage = nil
        defer { isCompletingSignIn = false }

        do {
            let creds = try await client.completeOAuthFlow(code: code, state: state, pendingFlow: pendingFlow)
            try store.save(creds)
            isDemoMode = false
            credentials = creds
            await refreshTabs()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func refreshTabs() async {
        if isDemoMode {
            lastSyncedAt = Date()
            return
        }
        guard let credentials else { return }
        isLoadingTabs = true
        errorMessage = nil
        defer { isLoadingTabs = false }

        do {
            let fetched = try await client.fetchSyncedTabs(credentials: credentials)
            devices = fetched
            lastSyncedAt = Date()
            if selectedDeviceID == nil || !fetched.contains(where: { $0.id == selectedDeviceID }) {
                selectedDeviceID = fetched.first?.id
            }
        } catch let error as FxAClientError where isUnauthorized(error) {
            errorMessage = error.localizedDescription
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func signOut() async {
        let tokenToRevoke = credentials?.refreshToken
        store.delete()
        credentials = nil
        devices = []
        lastSyncedAt = nil
        selectedDeviceID = nil
        isDemoMode = false
        errorMessage = nil
        if let tokenToRevoke {
            await client.destroyRefreshToken(tokenToRevoke)
        }
    }

    func enableDemoData() {
        let now = Date()
        devices = [
            SyncedDeviceTabs(
                id: "demo-macbook",
                clientName: "MacBook Pro (Firefox)",
                modifiedAt: now.addingTimeInterval(-120),
                tabs: [
                    SyncedTab(
                        id: "1",
                        title: "Pairing Flow Architecture | Firefox Ecosystem Platform",
                        url: URL(string: "https://mozilla.github.io/ecosystem-platform/explanation/pairing-flow-architecture")!,
                        urlHistory: ["https://mozilla.github.io/ecosystem-platform/explanation/pairing-flow-architecture"],
                        lastUsed: now.addingTimeInterval(-90),
                        isPinned: true,
                        tabGroupName: "Research"
                    ),
                    SyncedTab(
                        id: "2",
                        title: "SwiftUI NavigationSplitView Documentation",
                        url: URL(string: "https://developer.apple.com/documentation/swiftui/navigationsplitview")!,
                        urlHistory: ["https://developer.apple.com/documentation/swiftui/navigationsplitview"],
                        lastUsed: now.addingTimeInterval(-420)
                    ),
                    SyncedTab(
                        id: "3",
                        title: "RFC 7518 — JSON Web Algorithms (JWA)",
                        url: URL(string: "https://datatracker.ietf.org/doc/html/rfc7518")!,
                        urlHistory: ["https://datatracker.ietf.org/doc/html/rfc7518"],
                        lastUsed: now.addingTimeInterval(-1800),
                        tabGroupName: "Research"
                    ),
                    SyncedTab(
                        id: "4",
                        title: "Hacker News",
                        url: URL(string: "https://news.ycombinator.com/")!,
                        urlHistory: ["https://news.ycombinator.com/"],
                        lastUsed: now.addingTimeInterval(-3600)
                    ),
                ]
            ),
            SyncedDeviceTabs(
                id: "demo-work-mac",
                clientName: "Work MacBook (Firefox)",
                modifiedAt: now.addingTimeInterval(-5400),
                tabs: [
                    SyncedTab(
                        id: "5",
                        title: "Pull Requests · mozilla/application-services",
                        url: URL(string: "https://github.com/mozilla/application-services/pulls")!,
                        urlHistory: ["https://github.com/mozilla/application-services/pulls"],
                        lastUsed: now.addingTimeInterval(-5500)
                    ),
                    SyncedTab(
                        id: "6",
                        title: "Local Development Environment Notes",
                        url: URL(string: "https://ampcode.com/docs/orbs")!,
                        urlHistory: ["https://ampcode.com/docs/orbs"],
                        lastUsed: now.addingTimeInterval(-7200)
                    ),
                ]
            ),
        ]
        isDemoMode = true
        lastSyncedAt = now
        selectedDeviceID = devices.first?.id
    }

    private func isUnauthorized(_ error: FxAClientError) -> Bool {
        if case .unauthorized = error { return true }
        return false
    }
}
