import Foundation

public struct SyncBSO: Decodable, Sendable {
    public let id: String
    public let modified: Double?
    public let payload: String

    public init(id: String, modified: Double? = nil, payload: String) {
        self.id = id
        self.modified = modified
        self.payload = payload
    }
}

public struct EncryptedBSOPayload: Decodable, Sendable {
    public let ciphertext: String
    public let iv: String
    public let hmac: String

    enum CodingKeys: String, CodingKey {
        case ciphertext
        case iv = "IV"
        case hmac
    }
}

public struct CryptoKeysPayload: Decodable, Sendable {
    public let id: String
    public let `default`: [String]
    public let collections: [String: [String]]?

    public func keyBundle(for collection: String) throws -> SyncKeyBundle {
        let pair = collections?[collection] ?? self.default
        guard pair.count == 2 else {
            throw SyncCryptoError.missingCollectionKeys
        }
        return try SyncKeyBundle(encryptionKeyBase64: pair[0], hmacKeyBase64: pair[1])
    }
}

public struct SyncedTab: Identifiable, Codable, Equatable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let url: URL
    public let urlHistory: [String]
    public let lastUsed: Date?
    public let isInactive: Bool
    public let isPinned: Bool
    public let tabGroupName: String?
    public let windowID: String?

    public init(
        id: String,
        title: String,
        url: URL,
        urlHistory: [String],
        lastUsed: Date?,
        isInactive: Bool = false,
        isPinned: Bool = false,
        tabGroupName: String? = nil,
        windowID: String? = nil
    ) {
        self.id = id
        self.title = title
        self.url = url
        self.urlHistory = urlHistory
        self.lastUsed = lastUsed
        self.isInactive = isInactive
        self.isPinned = isPinned
        self.tabGroupName = tabGroupName
        self.windowID = windowID
    }

    public var displayTitle: String {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? (url.host ?? url.absoluteString) : trimmed
    }

    public var displayHost: String {
        url.host ?? url.absoluteString
    }
}

public struct SyncedDeviceTabs: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let clientName: String
    public let modifiedAt: Date?
    public let tabs: [SyncedTab]

    public init(id: String, clientName: String, modifiedAt: Date?, tabs: [SyncedTab]) {
        self.id = id
        self.clientName = clientName
        self.modifiedAt = modifiedAt
        self.tabs = tabs
    }
}

struct RawTabsRecord: Decodable {
    let id: String
    let clientName: String?
    let deleted: Bool?
    let tabsDisabled: Bool?
    let tabs: [RawTabEntry]?
    let tabGroups: [String: RawTabGroup]?
}

struct RawTabGroup: Decodable {
    let id: String?
    let name: String?
    let color: String?
}

struct RawTabEntry: Decodable {
    let title: String?
    let urlHistory: [String]?
    let lastUsed: Int64?
    let inactive: Bool?
    let pinned: Bool?
    let tabGroupId: String?
    let windowId: String?

    enum CodingKeys: String, CodingKey {
        case title
        case urlHistory
        case lastUsed
        case inactive
        case pinned
        case tabGroupId
        case windowId
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        title = try container.decodeIfPresent(String.self, forKey: .title)
        urlHistory = try container.decodeIfPresent([String].self, forKey: .urlHistory)
        inactive = try container.decodeIfPresent(Bool.self, forKey: .inactive)
        pinned = try container.decodeIfPresent(Bool.self, forKey: .pinned)
        tabGroupId = try container.decodeIfPresent(String.self, forKey: .tabGroupId)
        windowId = try container.decodeIfPresent(String.self, forKey: .windowId)

        // Older Firefox clients occasionally serialized `lastUsed` as a string.
        if let intVal = try? container.decodeIfPresent(Int64.self, forKey: .lastUsed) {
            lastUsed = intVal
        } else if let strVal = try? container.decodeIfPresent(String.self, forKey: .lastUsed),
                  let parsed = Int64(strVal) {
            lastUsed = parsed
        } else {
            lastUsed = nil
        }
    }
}

public enum TabsBSODecoder {
    public static func decryptCryptoKeys(bso: SyncBSO, rootKeyBundle: SyncKeyBundle) throws -> CryptoKeysPayload {
        let envelope = try JSONDecoder().decode(EncryptedBSOPayload.self, from: Data(bso.payload.utf8))
        let plaintext = try rootKeyBundle.decrypt(
            ciphertextBase64: envelope.ciphertext,
            ivBase64: envelope.iv,
            hmacHex: envelope.hmac
        )
        let keysPayload = try JSONDecoder().decode(CryptoKeysPayload.self, from: plaintext)
        guard keysPayload.id == bso.id else {
            throw SyncCryptoError.recordIDMismatch(expected: bso.id, actual: keysPayload.id)
        }
        return keysPayload
    }

    public static func decryptDeviceTabs(bso: SyncBSO, tabsKeyBundle: SyncKeyBundle) throws -> SyncedDeviceTabs? {
        let envelope = try JSONDecoder().decode(EncryptedBSOPayload.self, from: Data(bso.payload.utf8))
        let plaintext = try tabsKeyBundle.decrypt(
            ciphertextBase64: envelope.ciphertext,
            ivBase64: envelope.iv,
            hmacHex: envelope.hmac
        )
        let record = try JSONDecoder().decode(RawTabsRecord.self, from: plaintext)
        guard record.id == bso.id else {
            throw SyncCryptoError.recordIDMismatch(expected: bso.id, actual: record.id)
        }
        if record.deleted == true || record.tabsDisabled == true {
            return nil
        }

        let groups = record.tabGroups ?? [:]
        var parsedTabs: [SyncedTab] = []
        for (index, entry) in (record.tabs ?? []).enumerated() {
            let history = entry.urlHistory ?? []
            guard let firstURLString = history.first,
                  let url = URL(string: firstURLString),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https" else {
                continue
            }

            let lastUsedDate: Date?
            if let seconds = entry.lastUsed, seconds > 0 {
                // Firefox desktop writes seconds since epoch; handle ms defensively if seen.
                let normalizedSeconds = seconds > 10_000_000_000 ? Double(seconds) / 1000.0 : Double(seconds)
                lastUsedDate = Date(timeIntervalSince1970: normalizedSeconds)
            } else {
                lastUsedDate = nil
            }

            let groupName: String?
            if let groupID = entry.tabGroupId, !groupID.isEmpty {
                let candidate = groups[groupID]?.name?.trimmingCharacters(in: .whitespacesAndNewlines)
                groupName = (candidate?.isEmpty == false) ? candidate : nil
            } else {
                groupName = nil
            }

            let tab = SyncedTab(
                id: "\(record.id)#\(index)#\(firstURLString)",
                title: entry.title ?? "",
                url: url,
                urlHistory: history,
                lastUsed: lastUsedDate,
                isInactive: entry.inactive ?? false,
                isPinned: entry.pinned ?? false,
                tabGroupName: groupName,
                windowID: (entry.windowId?.isEmpty == false) ? entry.windowId : nil
            )
            parsedTabs.append(tab)
        }

        // Most recently used tabs first; preserve original order as tie-breaker.
        let indexed = parsedTabs.enumerated().sorted { lhs, rhs in
            switch (lhs.element.lastUsed, rhs.element.lastUsed) {
            case let (l?, r?) where l != r:
                return l > r
            case (_?, nil):
                return true
            case (nil, _?):
                return false
            default:
                return lhs.offset < rhs.offset
            }
        }

        let clientName = (record.clientName?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap {
            $0.isEmpty ? nil : $0
        } ?? "Firefox Device"

        return SyncedDeviceTabs(
            id: record.id,
            clientName: clientName,
            modifiedAt: bso.modified.map { Date(timeIntervalSince1970: $0) },
            tabs: indexed.map(\.element)
        )
    }
}
