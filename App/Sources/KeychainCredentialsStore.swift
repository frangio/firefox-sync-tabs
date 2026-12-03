import FirefoxSyncCore
import Foundation
import Security

struct KeychainStoreError: LocalizedError {
    let status: OSStatus

    var errorDescription: String? {
        "Keychain operation failed with status \(status)."
    }
}

struct CachedTabsSnapshot: Codable, Sendable {
    let devices: [SyncedDeviceTabs]
    let lastSyncedAt: Date?
    let lastTabsCollectionModified: Double?
}

/// The last fetched tabs, kept on disk so they show right away on the next launch.
/// Best-effort: a failed read or write never blocks sync.
struct TabsCacheStore: Sendable {
    private let url = URL.cachesDirectory.appending(path: "cached-tabs.json")

    func load() -> CachedTabsSnapshot? {
        try? JSONDecoder().decode(CachedTabsSnapshot.self, from: Data(contentsOf: url))
    }

    func save(_ snapshot: CachedTabsSnapshot) {
        try? FileManager.default.createDirectory(at: URL.cachesDirectory, withIntermediateDirectories: true)
        try? JSONEncoder().encode(snapshot).write(to: url, options: [.atomic, .completeFileProtectionUnlessOpen])
    }

    func delete() {
        try? FileManager.default.removeItem(at: url)
    }
}

struct KeychainCredentialsStore: Sendable {
    private let account = "mozilla-sync-credentials"
    private let pendingRevocationsAccount = "mozilla-sync-pending-revocations"

    private var service: String {
        Bundle.main.bundleIdentifier ?? "net.frangio.FirefoxSyncTabs"
    }

    private var installMarkerKey: String {
        "\(service).installInitialized"
    }

    /// Keychain items survive app uninstall on iOS. On first launch of a fresh install
    /// (detected via UserDefaults, which is cleared on uninstall), wipe any leftover item.
    func clearStaleCredentialsOnFreshInstall() {
        let defaults = UserDefaults.standard
        guard !defaults.bool(forKey: installMarkerKey) else { return }
        try? delete()
        try? savePendingRevocations([])
        defaults.set(true, forKey: installMarkerKey)
    }

    func load() throws -> FxAAccountCredentials? {
        try loadCodable(FxAAccountCredentials.self, account: account)
    }

    func save(_ credentials: FxAAccountCredentials) throws {
        try saveCodable(credentials, account: account)
    }

    func delete() throws {
        try deleteItem(account: account)
    }

    func loadPendingRevocations() -> [String] {
        (try? loadCodable([String].self, account: pendingRevocationsAccount)) ?? []
    }

    func savePendingRevocations(_ tokens: [String]) throws {
        if tokens.isEmpty {
            try deleteItem(account: pendingRevocationsAccount)
        } else {
            try saveCodable(tokens, account: pendingRevocationsAccount)
        }
    }

    /// The query that finds the item for `account`, plus `extra` attributes.
    private func query(_ account: String, _ extra: [CFString: Any] = [:]) -> CFDictionary {
        let item: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
        ]
        return item.merging(extra) { $1 } as CFDictionary
    }

    private func loadCodable<T: Decodable>(_ type: T.Type, account: String) throws -> T? {
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query(account, [kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne]), &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainStoreError(status: status)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func saveCodable<T: Encodable>(_ value: T, account: String) throws {
        let attributes: [CFString: Any] = [
            kSecValueData: try JSONEncoder().encode(value),
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var status = SecItemUpdate(query(account), attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query(account, attributes), nil)
        }
        guard status == errSecSuccess else {
            throw KeychainStoreError(status: status)
        }
    }

    private func deleteItem(account: String) throws {
        let status = SecItemDelete(query(account))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError(status: status)
        }
    }
}
