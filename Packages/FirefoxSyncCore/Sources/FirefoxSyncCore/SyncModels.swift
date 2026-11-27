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

public struct EncryptedBSOPayload: Codable, Equatable, Sendable {
    public let ciphertext: String
    public let iv: String
    public let hmac: String

    public init(ciphertext: String, iv: String, hmac: String) {
        self.ciphertext = ciphertext
        self.iv = iv
        self.hmac = hmac
    }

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
    public let iconURL: URL?
    public let lastUsed: Date?
    public let isInactive: Bool
    public let isPinned: Bool
    public let tabGroupName: String?
    public let windowID: String?

    public init(
        id: String,
        title: String,
        url: URL,
        iconURL: URL? = nil,
        lastUsed: Date?,
        isInactive: Bool = false,
        isPinned: Bool = false,
        tabGroupName: String? = nil,
        windowID: String? = nil
    ) {
        self.id = id
        self.title = title
        self.url = url
        self.iconURL = iconURL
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

public struct FxADeviceRecord: Decodable, Equatable, Sendable {
    public let id: String
    public let name: String?
    public let type: String?
    public let isCurrentDevice: Bool?

    public init(id: String, name: String? = nil, type: String? = nil, isCurrentDevice: Bool? = nil) {
        self.id = id
        self.name = name
        self.type = type
        self.isCurrentDevice = isCurrentDevice
    }
}

public struct SyncClientRecord: Equatable, Sendable {
    public let id: String
    public let fxaDeviceID: String?
    public let name: String?
    public let modifiedAt: Date?

    public init(id: String, fxaDeviceID: String? = nil, name: String? = nil, modifiedAt: Date? = nil) {
        self.id = id
        self.fxaDeviceID = fxaDeviceID
        self.name = name
        self.modifiedAt = modifiedAt
    }
}

public struct LocalDeviceInfo: Equatable, Sendable {
    public let name: String
    public let type: String
    public let formFactor: String
    public let os: String
    public let appPackage: String
    public let application: String
    public let version: String

    public init(
        name: String,
        type: String,
        formFactor: String,
        os: String = "iOS",
        appPackage: String = "net.frangio.FirefoxSyncTabs",
        application: String = "Firefox Sync Tabs",
        version: String = "1.0"
    ) {
        self.name = name
        self.type = type
        self.formFactor = formFactor
        self.os = os
        self.appPackage = appPackage
        self.application = application
        self.version = version
    }
}

public struct SyncedTabsFetchResult: Equatable, Sendable {
    public let devices: [SyncedDeviceTabs]
    public let updatedCredentials: FxAAccountCredentials?
    public let tabsCollectionModified: Double?
    public let didSkipUnchanged: Bool

    public init(
        devices: [SyncedDeviceTabs],
        updatedCredentials: FxAAccountCredentials? = nil,
        tabsCollectionModified: Double? = nil,
        didSkipUnchanged: Bool = false
    ) {
        self.devices = devices
        self.updatedCredentials = updatedCredentials
        self.tabsCollectionModified = tabsCollectionModified
        self.didSkipUnchanged = didSkipUnchanged
    }
}

struct OutgoingClientRecord: Encodable {
    let id: String
    let name: String
    let type: String
    let commands: [String]
    let version: String
    let protocols: [String]
    let os: String
    let appPackage: String
    let application: String
    let formfactor: String
    let fxaDeviceId: String
}

struct OutgoingSyncBSO: Encodable {
    let id: String
    let payload: String
    let ttl: Int
}

struct RawClientRecord: Decodable {
    let id: String
    let name: String?
    let fxaDeviceId: String?
    let deleted: Bool?
}

public enum ActiveDeviceFilter {
    /// Filters synced tab records down to devices that match an active Mozilla Account device,
    /// mirroring Firefox's `clients.sys.mjs` + `TabsStorage` reconciliation.
    public static func filter(
        devices: [SyncedDeviceTabs],
        fxaDevices: [FxADeviceRecord],
        syncClients: [SyncClientRecord]
    ) -> [SyncedDeviceTabs] {
        var activeByFxAID: [String: FxADeviceRecord] = [:]
        for device in fxaDevices where device.isCurrentDevice != true && !device.id.isEmpty {
            activeByFxAID[device.id] = device
        }

        // Map Sync `clients` record IDs to their FxA device ID.
        var syncIDToFxAID: [String: String] = [:]
        for client in syncClients {
            if let fxaID = client.fxaDeviceID, !fxaID.isEmpty {
                syncIDToFxAID[client.id] = fxaID
            }
        }

        // Keep only the most recently modified tabs record per active FxA device ID so
        // stale duplicate Sync client records from reinstalls do not duplicate a device.
        var bestByFxAID: [String: SyncedDeviceTabs] = [:]
        for device in devices {
            let matchedFxAID: String
            if activeByFxAID[device.id] != nil {
                matchedFxAID = device.id
            } else if let mapped = syncIDToFxAID[device.id], activeByFxAID[mapped] != nil {
                matchedFxAID = mapped
            } else {
                continue
            }

            let preferredName: String
            if let rawFxAName = activeByFxAID[matchedFxAID]?.name {
                let sanitized = TabsBSODecoder.sanitizeDisplayText(rawFxAName)
                preferredName = sanitized.isEmpty ? device.clientName : sanitized
            } else {
                preferredName = device.clientName
            }

            let resolved = SyncedDeviceTabs(
                id: device.id,
                clientName: preferredName,
                modifiedAt: device.modifiedAt,
                tabs: device.tabs
            )

            if let existing = bestByFxAID[matchedFxAID] {
                let existingDate = existing.modifiedAt ?? .distantPast
                let candidateDate = resolved.modifiedAt ?? .distantPast
                if candidateDate > existingDate {
                    bestByFxAID[matchedFxAID] = resolved
                }
            } else {
                bestByFxAID[matchedFxAID] = resolved
            }
        }

        return bestByFxAID.values.sorted { lhs, rhs in
            let lDate = lhs.modifiedAt ?? .distantPast
            let rDate = rhs.modifiedAt ?? .distantPast
            if lDate != rDate {
                return lDate > rDate
            }
            return lhs.clientName.localizedCaseInsensitiveCompare(rhs.clientName) == .orderedAscending
        }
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
    let icon: String?
    let lastUsed: Int64?
    let inactive: Bool?
    let pinned: Bool?
    let tabGroupId: String?
    let windowId: String?

    enum CodingKeys: String, CodingKey {
        case title
        case urlHistory
        case icon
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
        icon = try container.decodeIfPresent(String.self, forKey: .icon)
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
        guard bso.id == "keys" else {
            throw SyncCryptoError.recordIDMismatch(expected: "keys", actual: bso.id)
        }
        let envelope = try JSONDecoder().decode(EncryptedBSOPayload.self, from: Data(bso.payload.utf8))
        let plaintext = try rootKeyBundle.decrypt(
            ciphertextBase64: envelope.ciphertext,
            ivBase64: envelope.iv,
            hmacHex: envelope.hmac
        )
        let keysPayload = try JSONDecoder().decode(CryptoKeysPayload.self, from: plaintext)
        guard keysPayload.id == "keys" else {
            throw SyncCryptoError.recordIDMismatch(expected: "keys", actual: keysPayload.id)
        }
        return keysPayload
    }

    public static func decryptClientRecord(bso: SyncBSO, clientsKeyBundle: SyncKeyBundle) throws -> SyncClientRecord? {
        let envelope = try JSONDecoder().decode(EncryptedBSOPayload.self, from: Data(bso.payload.utf8))
        let plaintext = try clientsKeyBundle.decrypt(
            ciphertextBase64: envelope.ciphertext,
            ivBase64: envelope.iv,
            hmacHex: envelope.hmac
        )
        let record = try JSONDecoder().decode(RawClientRecord.self, from: plaintext)
        guard record.id == bso.id else {
            throw SyncCryptoError.recordIDMismatch(expected: bso.id, actual: record.id)
        }
        if record.deleted == true {
            return nil
        }
        let sanitizedName = record.name.map { sanitizeDisplayText($0) }
        return SyncClientRecord(
            id: record.id,
            fxaDeviceID: (record.fxaDeviceId?.isEmpty == false) ? record.fxaDeviceId : nil,
            name: (sanitizedName?.isEmpty == false) ? sanitizedName : nil,
            modifiedAt: bso.modified.map { Date(timeIntervalSince1970: $0) }
        )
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
                  let url = validatedTabURL(from: firstURLString) else {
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
            if let groupID = entry.tabGroupId, !groupID.isEmpty,
               let rawGroup = groups[groupID]?.name {
                let sanitized = sanitizeDisplayText(rawGroup)
                groupName = sanitized.isEmpty ? nil : sanitized
            } else {
                groupName = nil
            }

            let tab = SyncedTab(
                id: "\(record.id)#\(index)#\(firstURLString)",
                title: sanitizeDisplayText(entry.title ?? ""),
                url: url,
                iconURL: entry.icon.flatMap { validatedIconURL(from: $0) },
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

        let sanitizedClientName = sanitizeDisplayText(record.clientName ?? "")
        let clientName = sanitizedClientName.isEmpty ? "Firefox Device" : sanitizedClientName

        return SyncedDeviceTabs(
            id: record.id,
            clientName: clientName,
            modifiedAt: bso.modified.map { Date(timeIntervalSince1970: $0) },
            tabs: indexed.map(\.element)
        )
    }

    /// Strips Unicode bidirectional override/isolate control characters and trims whitespace.
    public static func sanitizeDisplayText(_ text: String) -> String {
        let filtered = text.unicodeScalars.filter { scalar in
            switch scalar.value {
            case 0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069:
                return false
            default:
                return true
            }
        }
        return String(String.UnicodeScalarView(filtered)).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Accepts only `http`/`https` URLs with a non-empty host and no userinfo (`user@host` spoofing).
    public static func validatedTabURL(from rawString: String) -> URL? {
        guard let components = URLComponents(string: rawString),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil,
              components.password == nil,
              let url = components.url else {
            return nil
        }
        return url
    }

    /// Accepts only `https` favicon URLs with a non-empty host and no userinfo.
    public static func validatedIconURL(from rawString: String) -> URL? {
        guard let components = URLComponents(string: rawString),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil,
              components.password == nil,
              let url = components.url else {
            return nil
        }
        return url
    }
}
