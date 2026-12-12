import FirefoxSyncCore
import SwiftUI

struct ContentView: View {
    @ObservedObject var model: AppModel
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            if model.isSignedIn {
                tabsListView
            } else {
                SignInLandingView(model: model)
            }
        }
        .sheet(item: $model.activeSignInMode) { mode in
            FxASignInSheet(
                mode: mode,
                onComplete: { code, state, pendingFlow in
                    model.activeSignInMode = nil
                    Task {
                        await model.completeSignIn(code: code, state: state, pendingFlow: pendingFlow)
                    }
                },
                onError: { message in
                    model.activeSignInMode = nil
                    model.errorMessage = message
                },
                onCancel: {
                    model.activeSignInMode = nil
                }
            )
        }
        .sheet(isPresented: $model.isShowingQRScanner) {
            QRScannerSheet(
                onScan: { url in
                    model.handleScannedPairingURL(url)
                },
                onCancel: {
                    model.isShowingQRScanner = false
                }
            )
        }
        .onAppear {
            model.handleScenePhaseChange(scenePhase)
        }
        .onChange(of: scenePhase) { _, newPhase in
            model.handleScenePhaseChange(newPhase)
        }
    }

    private var tabsListView: some View {
        let isCompact = horizontalSizeClass == .compact
        return NavigationStack {
            tabsListContent(devices: model.filteredDevices)
                .navigationBarTitleDisplayMode(.inline)
                .searchable(text: $model.searchText, prompt: "Search tabs or domains")
                .minimizedSearchToolbar()
                .toolbar {
                    if isCompact {
                        bottomToolbarItems
                    } else {
                        regularTopToolbarItems
                    }
                }
                .toolbar(isCompact ? .hidden : .visible, for: .navigationBar)
        }
    }

    @ViewBuilder
    private func tabsListContent(devices: [SyncedDeviceTabs]) -> some View {
        List {
            if let error = model.errorMessage {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(.callout)
                }
            }

            ForEach(devices) { device in
                let windowCount = device.windows.count

                ForEach(Array(device.windows.enumerated()), id: \.element.id) { offset, window in
                    Section {
                        ForEach(window.tabs) { tab in
                            TabRowView(
                                tab: tab,
                                deviceName: device.clientName,
                                onClose: model.canCloseTabs(on: device)
                                    ? { Task { await model.closeTab(tab, on: device) } }
                                    : nil
                            )
                            .opacity(staleOpacity)
                        }
                    } header: {
                        // Mirrors TabRowView: a 26pt icon column and 12pt spacing,
                        // so the device name lines up with the tab titles.
                        HStack(alignment: .firstTextBaseline, spacing: 12) {
                            Image(systemName: deviceSymbol(for: device.clientName))
                                .frame(width: 26)
                            VStack(alignment: .leading, spacing: 2) {
                                if windowCount > 1 {
                                    Text("\(device.clientName) \(windowNumberText(offset + 1))")
                                } else {
                                    Text(device.clientName)
                                }
                                if let modified = device.modifiedAt {
                                    Text("Synced \(RelativeTime.string(for: modified))")
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .opacity(staleOpacity)
                    }
                    .headerProminence(.increased)
                }
            }
        }
        .listStyle(.insetGrouped)
        .overlay {
            if devices.isEmpty {
                if model.isLoadingTabs {
                    VStack(spacing: 12) {
                        ProgressView()
                            .controlSize(.regular)
                        Text("Syncing tabs…")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } else if !model.searchText.isEmpty {
                    ContentUnavailableView.search(text: model.searchText)
                } else {
                    ContentUnavailableView(
                        "No Synced Tabs",
                        systemImage: "macwindow.on.rectangle",
                        description: Text("Make sure Open Tabs sync is enabled in Firefox on your MacBook, then pull to refresh.")
                    )
                }
            }
        }
        .refreshable {
            await model.refreshTabs(forceFullFetch: true, silent: !devices.isEmpty)
        }
    }

    /// Cached tabs from more than a minute ago stay dimmed until the sync on open replaces them.
    private var staleOpacity: Double {
        model.isShowingStaleTabs ? 0.4 : 1
    }

    /// SF Symbols has numbered squares for 0 through 50.
    private func windowNumberText(_ number: Int) -> Text {
        number <= 50
            ? Text(Image(systemName: "\(number).square"))
            : Text("\(Image(systemName: "macwindow")) \(number)")
    }

    @ToolbarContentBuilder
    private var bottomToolbarItems: some ToolbarContent {
        if #available(iOS 26.0, *) {
            if model.isSyncingOnOpen || model.syncOnOpenError != nil {
                ToolbarItem(placement: .bottomBar) {
                    syncStatus
                }
            }
            ToolbarSpacer(.flexible, placement: .bottomBar)
            ToolbarItem(placement: .bottomBar) {
                accountMenu
            }
            DefaultToolbarItem(kind: .search, placement: .bottomBar)
        } else {
            ToolbarItemGroup(placement: .bottomBar) {
                if model.isSyncingOnOpen || model.syncOnOpenError != nil {
                    syncStatus
                }
                Spacer()
                accountMenu
            }
        }
    }

    @ToolbarContentBuilder
    private var regularTopToolbarItems: some ToolbarContent {
        if model.isSyncingOnOpen || model.syncOnOpenError != nil {
            ToolbarItem(placement: .topBarLeading) {
                syncStatus
            }
        }
        ToolbarItem(placement: .topBarTrailing) {
            accountMenu
        }
        if #available(iOS 26.0, *) {
            DefaultToolbarItem(kind: .search, placement: .topBarTrailing)
        }
    }

    @ViewBuilder
    private var syncStatus: some View {
        if model.isSyncingOnOpen {
            ProgressView()
                .accessibilityLabel("Syncing tabs")
        } else if let error = model.syncOnOpenError {
            Menu {
                Section(error) {
                    Button {
                        Task { await model.syncOnOpen() }
                    } label: {
                        Label("Try Again", systemImage: "arrow.clockwise")
                    }
                }
            } label: {
                Image(systemName: "exclamationmark.triangle")
            }
            .accessibilityLabel("Sync failed")
        }
    }

    private var accountMenu: some View {
        Menu {
            if let email = model.credentials?.email {
                Text(email)
            } else if model.isDemoMode {
                Text("Demo Mode")
            }
            if let synced = model.lastSyncedAt {
                Text("Updated \(synced.formatted(date: .omitted, time: .shortened))")
            }
            Divider()
            Button(role: .destructive) {
                Task { await model.signOut() }
            } label: {
                Label(model.isDemoMode ? "Exit Demo" : "Sign Out", systemImage: "rectangle.portrait.and.arrow.right")
            }
            .disabled(model.isSigningOut)
        } label: {
            Image(systemName: "person.crop.circle")
        }
        .accessibilityLabel("Account")
    }

    private func deviceSymbol(for name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("iphone") || lower.contains("phone") || lower.contains("android") {
            return "iphone"
        } else if lower.contains("ipad") || lower.contains("tablet") {
            return "ipad"
        }
        return "laptopcomputer"
    }
}

private struct TabRowView: View {
    let tab: SyncedTab
    let deviceName: String
    /// Set when the tab's device accepts close commands.
    let onClose: (() -> Void)?
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button {
            openURL(tab.url)
        } label: {
            HStack(alignment: .top, spacing: 12) {
                FaviconView(iconURL: tab.iconURL, pageURL: tab.url)
                    .overlay(alignment: .bottomTrailing) {
                        if tab.isPinned {
                            Image(systemName: "pin.circle.fill")
                                .font(.system(size: 13))
                                .symbolRenderingMode(.palette)
                                .foregroundStyle(.white, .orange)
                                .background(Circle().fill(Color(.secondarySystemGroupedBackground)).padding(-1.5))
                                .offset(x: 4, y: 4)
                                .accessibilityLabel("Pinned")
                        }
                    }
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 4) {
                    Text(tab.displayTitle)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .lineLimit(2)

                    HStack(spacing: 8) {
                        Text(tab.displayHost)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)

                        if let group = tab.tabGroupName {
                            Text(group)
                                .font(.caption2)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.orange.opacity(0.14), in: Capsule())
                                .foregroundStyle(.orange)
                        }

                        Spacer()

                        if let lastUsed = tab.lastUsed {
                            Text(RelativeTime.string(for: lastUsed))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
            }
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .swipeActions(edge: .leading) {
            if let onClose {
                Button {
                    openURL(tab.url)
                    onClose()
                } label: {
                    Label("Move to Safari", systemImage: "safari")
                }
                .tint(.blue)
            }
        }
        .swipeActions(edge: .trailing) {
            if let onClose {
                Button(role: .destructive, action: onClose) {
                    Label("Close Tab", systemImage: "xmark")
                }
            }
        }
        .contextMenu {
            Button {
                openURL(tab.url)
            } label: {
                Label("Open in Safari", systemImage: "safari")
            }
            Button {
                UIPasteboard.general.url = tab.url
            } label: {
                Label("Copy Link", systemImage: "doc.on.doc")
            }
            ShareLink(item: tab.url) {
                Label("Share", systemImage: "square.and.arrow.up")
            }
            if let onClose {
                Divider()
                Button(role: .destructive, action: onClose) {
                    Label("Close Tab on \(deviceName)", systemImage: "xmark")
                }
            }
        }
    }
}

private struct SignInLandingView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                Spacer()

                Image(systemName: "safari.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(.orange.gradient)

                VStack(spacing: 8) {
                    Text("FF Tabs")
                        .font(.largeTitle.bold())
                    Text("View open tabs from your MacBook's Firefox and open them directly in Safari.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 340)
                }

                if let error = model.errorMessage {
                    Text(error)
                        .font(.callout)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }

                if model.isCompletingSignIn {
                    ProgressView("Finishing Mozilla Sync sign-in…")
                } else {
                    VStack(spacing: 12) {
                        Button {
                            model.startQRPairing()
                        } label: {
                            Label("Pair with QR Code (firefox.com/pair)", systemImage: "qrcode.viewfinder")
                                .frame(maxWidth: 320)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.large)

                        Button {
                            model.startEmailSignIn()
                        } label: {
                            Label("Sign in with Mozilla Account", systemImage: "person.badge.key")
                                .frame(maxWidth: 320)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                    }
                }

                Spacer()

                VStack(spacing: 6) {
                    Text("This app only reads Sync tabs, but stored credentials grant full Mozilla Sync access in this device's Keychain.")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 320)

                    Button("Preview Sample Tabs") {
                        model.enableDemoData()
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.bottom, 12)
            }
            .padding()
        }
    }
}

private enum RelativeTime {
    static let formatter: RelativeDateTimeFormatter = {
        let f = RelativeDateTimeFormatter()
        f.unitsStyle = .abbreviated
        return f
    }()

    static func string(for date: Date, relativeTo now: Date = Date()) -> String {
        if abs(now.timeIntervalSince(date)) < 60 {
            return "just now"
        }
        return formatter.localizedString(for: date, relativeTo: now)
    }
}

private extension View {
    @ViewBuilder
    func minimizedSearchToolbar() -> some View {
        if #available(iOS 26.0, *) {
            self.searchToolbarBehavior(.minimize)
        } else {
            self
        }
    }
}
