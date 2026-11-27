import FirefoxSyncCore
import SwiftUI

struct ContentView: View {
    @ObservedObject var model: AppModel
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    var body: some View {
        Group {
            if model.isSignedIn {
                if horizontalSizeClass == .regular {
                    iPadSplitView
                } else {
                    iPhoneListView
                }
            } else {
                SignInLandingView(model: model)
            }
        }
        .sheet(item: $model.activeSignInMode) { mode in
            FxASignInSheet(
                mode: mode,
                onComplete: { code, state, pendingFlow in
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
        .task {
            if model.credentials != nil && model.devices.isEmpty {
                await model.refreshTabs()
            }
        }
    }

    // MARK: - iPhone Layout

    private var iPhoneListView: some View {
        NavigationStack {
            tabsListContent(devices: model.filteredDevices)
                .navigationTitle("Firefox Tabs")
                .searchable(text: $model.searchText, prompt: "Search tabs or domains")
                .toolbar {
                    accountToolbarItems
                }
        }
    }

    // MARK: - iPad Split Layout

    private var iPadSplitView: some View {
        NavigationSplitView {
            List(selection: $model.selectedDeviceID) {
                Section("Devices") {
                    ForEach(model.devices) { device in
                        HStack {
                            Label(device.clientName, systemImage: deviceSymbol(for: device.clientName))
                            Spacer()
                            Text("\(device.tabs.count)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .tag(device.id)
                    }
                }
            }
            .navigationTitle("Firefox Tabs")
            .toolbar {
                accountToolbarItems
            }
        } detail: {
            tabsListContent(devices: detailDevicesForIPad, showSectionHeaders: detailDevicesForIPad.count != 1)
                .navigationTitle(detailDevicesForIPad.count == 1 ? detailDevicesForIPad[0].clientName : "All Tabs")
                .searchable(text: $model.searchText, prompt: "Search tabs or domains")
        }
    }

    private var detailDevicesForIPad: [SyncedDeviceTabs] {
        if !model.searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return model.filteredDevices
        }
        if let selectedID = model.selectedDeviceID,
           let device = model.devices.first(where: { $0.id == selectedID }) {
            return [device]
        }
        return model.filteredDevices
    }

    @ViewBuilder
    private func tabsListContent(devices: [SyncedDeviceTabs], showSectionHeaders: Bool = true) -> some View {
        List {
            if let error = model.errorMessage {
                Section {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .font(.callout)
                }
            }

            if model.isDemoMode {
                Section {
                    Label("Previewing sample tabs (Demo Mode)", systemImage: "sparkles")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } else if let email = model.credentials?.email, !email.isEmpty {
                Section {
                    Label("Signed in as \(email)", systemImage: "person.crop.circle.badge.checkmark")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            if devices.isEmpty {
                Section {
                    if model.isLoadingTabs {
                        HStack(spacing: 12) {
                            ProgressView()
                            Text("Syncing tabs from Mozilla…")
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 12)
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
            } else {
                ForEach(devices) { device in
                    Section {
                        ForEach(device.tabs) { tab in
                            TabRowView(tab: tab)
                        }
                    } header: {
                        if showSectionHeaders {
                            HStack {
                                Label(device.clientName, systemImage: deviceSymbol(for: device.clientName))
                                Spacer()
                                Text("\(device.tabs.count)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    } footer: {
                        if let modified = device.modifiedAt {
                            Text("Synced \(RelativeTime.string(for: modified))")
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .refreshable {
            await model.refreshTabs()
        }
    }

    @ToolbarContentBuilder
    private var accountToolbarItems: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            Button {
                Task { await model.refreshTabs() }
            } label: {
                if model.isLoadingTabs {
                    ProgressView()
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .disabled(model.isLoadingTabs)
            .accessibilityLabel("Refresh Tabs")
        }

        ToolbarItem(placement: .topBarTrailing) {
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
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button {
            openURL(tab.url)
        } label: {
            HStack(alignment: .top, spacing: 12) {
                FaviconView(iconURL: tab.iconURL, pageURL: tab.url)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        if tab.isPinned {
                            Image(systemName: "pin.fill")
                                .font(.caption2)
                                .foregroundStyle(.orange)
                        }
                        Text(tab.displayTitle)
                            .font(.body)
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                    }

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
                    Text("Firefox Sync Tabs")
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
