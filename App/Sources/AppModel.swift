import FirefoxSyncCore
import Foundation
import SwiftUI
import UIKit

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
    /// A silent refresh of cached tabs when the app comes to the foreground.
    @Published var isSyncingOnOpen = false
    /// The cached tabs on screen are older than `staleTabsThreshold` and the sync on open has not finished yet.
    @Published var isShowingStaleTabs = false
    /// Why the last sync on open failed, while cached tabs stay on screen. Cleared by the next successful sync.
    @Published var syncOnOpenError: String?
    @Published var isCompletingSignIn = false
    @Published var isSigningOut = false
    @Published var errorMessage: String?
    @Published var lastSyncedAt: Date?
    @Published var searchText = ""
    @Published var activeSignInMode: SignInMode?
    @Published var isShowingQRScanner = false
    @Published var isDemoMode = false

    private let client = FirefoxSyncClient()
    private let store = KeychainCredentialsStore()
    private let tabsCache = TabsCacheStore()
    private var sessionGeneration: UInt64 = 0
    private var lastTabsCollectionModified: Double?
    private var isForegroundSyncActive = false
    private var refreshInFlight = false
    private var foregroundPollingTask: Task<Void, Never>?
    private static let foregroundPollIntervalSeconds: UInt64 = 10
    private static let staleTabsThreshold: TimeInterval = 60

    private static var currentLocalDeviceInfo: LocalDeviceInfo {
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        let modelLabel = isPad ? "iPad" : "iPhone"
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
        let bundleID = Bundle.main.bundleIdentifier ?? "net.frangio.FirefoxSyncTabs"
        return LocalDeviceInfo(
            name: "FF Tabs (\(modelLabel))",
            type: isPad ? "tablet" : "mobile",
            formFactor: isPad ? "tablet" : "phone",
            os: "iOS",
            appPackage: bundleID,
            application: "FF Tabs",
            version: version
        )
    }

    init() {
        store.clearStaleCredentialsOnFreshInstall()
        if ProcessInfo.processInfo.arguments.contains("--demo") {
            enableDemoData()
            return
        }
        do {
            credentials = try store.load()
            if credentials != nil, let cached = tabsCache.load() {
                devices = cached.devices
                lastSyncedAt = cached.lastSyncedAt
                lastTabsCollectionModified = cached.lastTabsCollectionModified
            } else {
                tabsCache.delete()
            }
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
            let matchedWindows = device.windows.compactMap { window -> SyncedWindow? in
                let matches = window.tabs.filter { tab in
                    tab.displayTitle.localizedCaseInsensitiveContains(query) ||
                    tab.url.absoluteString.localizedCaseInsensitiveContains(query) ||
                    (tab.tabGroupName?.localizedCaseInsensitiveContains(query) ?? false)
                }
                guard !matches.isEmpty else { return nil }
                return SyncedWindow(id: window.id, index: window.index, tabs: matches)
            }
            guard !matchedWindows.isEmpty else { return nil }
            return SyncedDeviceTabs(
                id: device.id,
                clientName: device.clientName,
                modifiedAt: device.modifiedAt,
                windows: matchedWindows,
                closeTabsDeviceID: device.closeTabsDeviceID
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
            devices = []
            lastSyncedAt = nil
            lastTabsCollectionModified = nil
            tabsCache.delete()
            credentials = creds
            if let previousRefreshToken, previousRefreshToken != creds.refreshToken {
                await revokeOrQueue(previousRefreshToken)
            }
            await refreshTabs(forceFullFetch: true)
            if isForegroundSyncActive {
                startForegroundPollingIfNeeded()
            }
        } catch {
            if generation == sessionGeneration {
                errorMessage = error.localizedDescription
            }
        }
    }

    func handleScenePhaseChange(_ phase: ScenePhase) {
        switch phase {
        case .active:
            isForegroundSyncActive = true
            guard credentials != nil, !isDemoMode else { return }
            startForegroundPollingIfNeeded()
            Task {
                await syncOnOpen()
            }
        case .inactive, .background:
            isForegroundSyncActive = false
            stopForegroundPolling()
        @unknown default:
            isForegroundSyncActive = false
            stopForegroundPolling()
        }
    }

    /// Refreshes when the app opens. With cached tabs on screen, shows progress and any failure in the toolbar.
    func syncOnOpen() async {
        let hasCachedTabs = !devices.isEmpty
        if hasCachedTabs {
            let isStale = lastSyncedAt.map { Date().timeIntervalSince($0) > Self.staleTabsThreshold } ?? true
            withAnimation {
                isSyncingOnOpen = true
                isShowingStaleTabs = isStale
                syncOnOpenError = nil
            }
        }
        let error = await refreshTabs(forceFullFetch: !hasCachedTabs, silent: hasCachedTabs)
        withAnimation {
            isSyncingOnOpen = false
            isShowingStaleTabs = false
            if hasCachedTabs, credentials != nil {
                syncOnOpenError = error
            }
        }
    }

    private func startForegroundPollingIfNeeded() {
        guard foregroundPollingTask == nil, credentials != nil, !isDemoMode else { return }
        foregroundPollingTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: Self.foregroundPollIntervalSeconds * 1_000_000_000)
                guard !Task.isCancelled, let self, self.isForegroundSyncActive else { break }
                await self.refreshTabs(forceFullFetch: false, silent: true)
            }
        }
    }

    private func stopForegroundPolling() {
        foregroundPollingTask?.cancel()
        foregroundPollingTask = nil
    }

    /// Returns the error message when the fetch fails for a reason other than a revoked session.
    @discardableResult
    func refreshTabs(forceFullFetch: Bool = true, silent: Bool = false) async -> String? {
        if forceFullFetch {
            await FaviconLoader.shared.clearFailures()
        }
        if isDemoMode {
            lastSyncedAt = Date()
            return nil
        }
        guard !refreshInFlight else { return nil }
        await retryPendingRevocations()
        guard let credentials else { return nil }
        let generation = sessionGeneration
        refreshInFlight = true
        if !silent {
            isLoadingTabs = true
            errorMessage = nil
        }
        defer {
            refreshInFlight = false
            if generation == sessionGeneration, !silent {
                isLoadingTabs = false
            }
        }

        do {
            let result = try await client.fetchSyncedTabs(
                credentials: credentials,
                localDevice: Self.currentLocalDeviceInfo,
                knownTabsCollectionModified: forceFullFetch ? nil : lastTabsCollectionModified,
                forceFullFetch: forceFullFetch
            )
            guard generation == sessionGeneration else { return nil }
            if let updated = result.updatedCredentials {
                self.credentials = updated
                try? store.save(updated)
            }
            if let tabsMod = result.tabsCollectionModified {
                lastTabsCollectionModified = tabsMod
            }
            if !result.didSkipUnchanged {
                if devices.isEmpty {
                    devices = result.devices
                } else {
                    withAnimation(.snappy) {
                        devices = result.devices
                    }
                }
            }
            let syncedAt = Date()
            lastSyncedAt = syncedAt
            tabsCache.save(
                CachedTabsSnapshot(
                    devices: devices,
                    lastSyncedAt: syncedAt,
                    lastTabsCollectionModified: lastTabsCollectionModified
                )
            )
            if silent {
                errorMessage = nil
            }
            if syncOnOpenError != nil {
                withAnimation { syncOnOpenError = nil }
            }
            return nil
        } catch let error as FxAClientError where isUnauthorized(error) {
            guard generation == sessionGeneration else { return nil }
            sessionGeneration &+= 1
            stopForegroundPolling()
            await client.clearCachedSession()
            try? store.delete()
            tabsCache.delete()
            self.credentials = nil
            devices = []
            lastSyncedAt = nil
            lastTabsCollectionModified = nil
            searchText = ""
            syncOnOpenError = nil
            errorMessage = error.localizedDescription
            return nil
        } catch {
            guard generation == sessionGeneration else { return nil }
            if !silent || devices.isEmpty {
                errorMessage = error.localizedDescription
            }
            return error.localizedDescription
        }
    }

    func canCloseTabs(on device: SyncedDeviceTabs) -> Bool {
        isDemoMode || device.closeTabsDeviceID != nil
    }

    /// Asks the device to close every tab with this tab's URL, as Firefox does, and hides them here right away.
    func closeTab(_ tab: SyncedTab, on device: SyncedDeviceTabs) async {
        guard canCloseTabs(on: device) else { return }
        if !isDemoMode {
            guard let credentials, let fxaDeviceID = device.closeTabsDeviceID else { return }
            // Finish sending even if the user just switched to Safari.
            let backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Close tab")
            defer { UIApplication.shared.endBackgroundTask(backgroundTask) }
            do {
                try await client.closeTabs(urls: [tab.url], onDevice: fxaDeviceID, credentials: credentials)
            } catch {
                errorMessage = error.localizedDescription
                return
            }
        }
        withAnimation(.snappy) {
            devices = devices.map { current in
                guard current.id == device.id else { return current }
                let windows = current.windows.compactMap { window -> SyncedWindow? in
                    let tabs = window.tabs.filter { $0.url != tab.url }
                    return tabs.isEmpty ? nil : SyncedWindow(id: window.id, index: window.index, tabs: tabs)
                }
                return SyncedDeviceTabs(
                    id: current.id,
                    clientName: current.clientName,
                    modifiedAt: current.modifiedAt,
                    windows: windows,
                    closeTabsDeviceID: current.closeTabsDeviceID
                )
            }
        }
    }

    func signOut() async {
        sessionGeneration &+= 1
        stopForegroundPolling()
        isSigningOut = true
        defer { isSigningOut = false }

        let currentCredentials = credentials
        if let currentCredentials {
            await client.deleteSyncClientRecord(credentials: currentCredentials)
        }

        let tokenToRevoke = currentCredentials?.refreshToken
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
        tabsCache.delete()

        credentials = nil
        devices = []
        lastSyncedAt = nil
        lastTabsCollectionModified = nil
        searchText = ""
        isDemoMode = false
        syncOnOpenError = nil
        errorMessage = keychainError ?? revocationWarning
    }

    func enableDemoData() {
        sessionGeneration &+= 1
        let now = Date()

        func tab(_ id: String, _ title: String, _ url: String, icon: String? = nil, minutesAgo: Double, pinned: Bool = false, index: Int) -> SyncedTab {
            SyncedTab(
                id: id,
                title: title,
                url: URL(string: url)!,
                iconURL: icon.flatMap(URL.init(string:)),
                lastUsed: now.addingTimeInterval(-minutesAgo * 60),
                isPinned: pinned,
                windowID: "window-0",
                tabIndex: index
            )
        }

        devices = [
            SyncedDeviceTabs(
                id: "demo-home",
                clientName: "Home",
                modifiedAt: now.addingTimeInterval(-120),
                windows: [
                    SyncedWindow(id: "window-0", index: 1, tabs: [
                        tab("1", "Gmail", "https://mail.google.com/", minutesAgo: 1, pinned: true, index: 0),
                        tab("2", "YouTube", "https://www.youtube.com/", minutesAgo: 4, index: 1),
                        tab("3", "Reddit - The heart of the internet", "https://www.reddit.com/", minutesAgo: 9, index: 2),
                        tab("4", "Wikipedia, the free encyclopedia", "https://en.wikipedia.org/wiki/Main_Page", minutesAgo: 25, index: 3),
                        tab("5", "Yahoo Finance - Stock Market Live, Quotes, Business & Finance News", "https://finance.yahoo.com/", minutesAgo: 40, index: 4),
                    ]),
                ]
            ),
            SyncedDeviceTabs(
                id: "demo-office",
                clientName: "Office",
                modifiedAt: now.addingTimeInterval(-5400),
                windows: [
                    SyncedWindow(id: "window-0", index: 1, tabs: [
                        tab("6", "Google Docs", "https://docs.google.com/document/", icon: "https://ssl.gstatic.com/docs/documents/images/docs-favicon-2026-v2.ico", minutesAgo: 90, pinned: true, index: 0),
                        tab("7", "Y Combinator", "https://www.ycombinator.com/", minutesAgo: 95, index: 1),
                        tab("8", "Claude", "https://claude.ai/new", minutesAgo: 100, index: 2),
                        tab("9", "Array.prototype.map() - JavaScript | MDN", "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array/map", minutesAgo: 120, index: 3),
                        tab("10", "GitHub", "https://github.com/", minutesAgo: 180, index: 4),
                    ]),
                ]
            ),
        ]
        isDemoMode = true
        lastSyncedAt = now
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
