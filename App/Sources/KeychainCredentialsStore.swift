import FirefoxSyncCore
import Foundation
import Security

enum KeychainStoreError: Error, LocalizedError {
    case encodingFailed
    case unexpectedStatus(OSStatus)

    var errorDescription: String? {
        switch self {
        case .encodingFailed:
            return "Could not encode credentials for Keychain storage."
        case .unexpectedStatus(let status):
            return "Keychain operation failed with status \(status)."
        }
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

    private func loadCodable<T: Decodable>(_ type: T.Type, account: String) throws -> T? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainStoreError.unexpectedStatus(status)
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func saveCodable<T: Encodable>(_ value: T, account: String) throws {
        let data = try JSONEncoder().encode(value)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]

        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = baseQuery
            for (k, v) in attributes {
                addQuery[k] = v
            }
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainStoreError.unexpectedStatus(addStatus)
            }
        } else if updateStatus != errSecSuccess {
            throw KeychainStoreError.unexpectedStatus(updateStatus)
        }
    }

    private func deleteItem(account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError.unexpectedStatus(status)
        }
    }
}
