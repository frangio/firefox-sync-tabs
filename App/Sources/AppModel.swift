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
    @Published var isSigningOut = false
    @Published var errorMessage: String?
    @Published var lastSyncedAt: Date?
    @Published var searchText = ""
    @Published var selectedDeviceID: String?
    @Published var activeSignInMode: SignInMode?
    @Published var isShowingQRScanner = false
    @Published var isDemoMode = false

    private let client = FirefoxSyncClient()
    private let store = KeychainCredentialsStore()
    private var sessionGeneration: UInt64 = 0

    init() {
        store.clearStaleCredentialsOnFreshInstall()
        if ProcessInfo.processInfo.arguments.contains("--demo") {
            enableDemoData()
            return
        }
        do {
            credentials = try store.load()
        } catch {
            errorMessage = error.localizedDescription
        }
        Task {
            await retryPendingRevocations()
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
        do {
            _ = try FxAPendingOAuthFlow.parsePairingQR(url)
            activeSignInMode = .pairing(url)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func completeSignIn(code: String, state: String, pendingFlow: FxAPendingOAuthFlow) async {
        activeSignInMode = nil
        sessionGeneration &+= 1
        let generation = sessionGeneration
        isCompletingSignIn = true
        errorMessage = nil
        defer {
            if generation == sessionGeneration {
                isCompletingSignIn = false
            }
        }

        let previousRefreshToken = credentials?.refreshToken
        do {
            let creds = try await client.completeOAuthFlow(code: code, state: state, pendingFlow: pendingFlow)
            guard generation == sessionGeneration else {
                // User cancelled or signed out while sign-in was completing; revoke the newly issued token.
                await revokeOrQueue(creds.refreshToken)
                return
            }
            do {
                try store.save(creds)
            } catch {
                await revokeOrQueue(creds.refreshToken)
                throw error
            }
            isDemoMode = false
            searchText = ""
            credentials = creds
            if let previousRefreshToken, previousRefreshToken != creds.refreshToken {
                await revokeOrQueue(previousRefreshToken)
            }
            await refreshTabs()
        } catch {
            if generation == sessionGeneration {
                errorMessage = error.localizedDescription
            }
        }
    }

    func refreshTabs() async {
        await FaviconLoader.shared.clearFailures()
        if isDemoMode {
            lastSyncedAt = Date()
            return
        }
        await retryPendingRevocations()
        guard let credentials else { return }
        let generation = sessionGeneration
        isLoadingTabs = true
        errorMessage = nil
        defer {
            if generation == sessionGeneration {
                isLoadingTabs = false
            }
        }

        do {
            let fetched = try await client.fetchSyncedTabs(credentials: credentials)
            guard generation == sessionGeneration else { return }
            devices = fetched
            lastSyncedAt = Date()
            if selectedDeviceID == nil || !fetched.contains(where: { $0.id == selectedDeviceID }) {
                selectedDeviceID = fetched.first?.id
            }
        } catch let error as FxAClientError where isUnauthorized(error) {
            guard generation == sessionGeneration else { return }
            sessionGeneration &+= 1
            try? store.delete()
            self.credentials = nil
            devices = []
            lastSyncedAt = nil
            selectedDeviceID = nil
            searchText = ""
            errorMessage = error.localizedDescription
        } catch {
            guard generation == sessionGeneration else { return }
            errorMessage = error.localizedDescription
        }
    }

    func signOut() async {
        sessionGeneration &+= 1
        isSigningOut = true
        defer { isSigningOut = false }

        let tokenToRevoke = credentials?.refreshToken
        var revocationWarning: String?
        if let tokenToRevoke {
            let revoked = await client.destroyRefreshToken(tokenToRevoke)
            if !revoked {
                enqueuePendingRevocation(tokenToRevoke)
                revocationWarning = "Signed out on this device, but couldn't reach Mozilla to revoke the session. It will retry automatically next time you're online, or you can remove this device at accounts.firefox.com/settings."
            }
        }

        var keychainError: String?
        do {
            try store.delete()
        } catch {
            keychainError = error.localizedDescription
        }

        credentials = nil
        devices = []
        lastSyncedAt = nil
        selectedDeviceID = nil
        searchText = ""
        isDemoMode = false
        errorMessage = keychainError ?? revocationWarning
    }

    func enableDemoData() {
        sessionGeneration &+= 1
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
                        iconURL: URL(string: "https://www.mozilla.org/media/img/favicons/mozilla/favicon.d25d81d39065.ico")!,
                        lastUsed: now.addingTimeInterval(-90),
                        isPinned: true,
                        tabGroupName: "Research"
                    ),
                    SyncedTab(
                        id: "2",
                        title: "SwiftUI NavigationSplitView Documentation",
                        url: URL(string: "https://developer.apple.com/documentation/swiftui/navigationsplitview")!,
                        iconURL: URL(string: "https://developer.apple.com/favicon.ico")!,
                        lastUsed: now.addingTimeInterval(-420)
                    ),
                    SyncedTab(
                        id: "3",
                        title: "RFC 7518 — JSON Web Algorithms (JWA)",
                        url: URL(string: "https://datatracker.ietf.org/doc/html/rfc7518")!,
                        lastUsed: now.addingTimeInterval(-1800),
                        tabGroupName: "Research"
                    ),
                    SyncedTab(
                        id: "4",
                        title: "Hacker News",
                        url: URL(string: "https://news.ycombinator.com/")!,
                        iconURL: URL(string: "https://news.ycombinator.com/y18.svg")!,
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
                        iconURL: URL(string: "https://github.githubassets.com/favicons/favicon.png")!,
                        lastUsed: now.addingTimeInterval(-5500)
                    ),
                    SyncedTab(
                        id: "6",
                        title: "Local Development Environment Notes",
                        url: URL(string: "https://ampcode.com/docs/orbs")!,
                        lastUsed: now.addingTimeInterval(-7200)
                    ),
                ]
            ),
        ]
        isDemoMode = true
        lastSyncedAt = now
        selectedDeviceID = devices.first?.id
    }

    private func revokeOrQueue(_ refreshToken: String) async {
        let revoked = await client.destroyRefreshToken(refreshToken)
        if !revoked {
            enqueuePendingRevocation(refreshToken)
        }
    }

    private func enqueuePendingRevocation(_ refreshToken: String) {
        var existing = store.loadPendingRevocations()
        if !existing.contains(refreshToken) {
            existing.append(refreshToken)
            try? store.savePendingRevocations(existing)
        }
    }

    private func retryPendingRevocations() async {
        let pending = store.loadPendingRevocations()
        guard !pending.isEmpty else { return }
        var remaining: [String] = []
        for token in pending {
            let revoked = await client.destroyRefreshToken(token)
            if !revoked {
                remaining.append(token)
            }
        }
        try? store.savePendingRevocations(remaining)
    }

    private func isUnauthorized(_ error: FxAClientError) -> Bool {
        if case .unauthorized = error { return true }
        return false
    }
}
