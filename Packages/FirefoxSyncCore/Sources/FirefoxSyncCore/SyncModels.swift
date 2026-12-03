import Foundation

struct SyncBSO: Decodable, Sendable {
    let id: String
    let modified: Double?
    let payload: String
}

struct EncryptedBSOPayload: Codable, Equatable, Sendable {
    let ciphertext: String
    let iv: String
    let hmac: String

    enum CodingKeys: String, CodingKey {
        case ciphertext
        case iv = "IV"
        case hmac
    }
}

struct CryptoKeysPayload: Decodable, Sendable, SyncRecord {
    let id: String
    let `default`: [String]
    let collections: [String: [String]]?

    func keyBundle(for collection: String) throws -> SyncKeyBundle {
        let pair = collections?[collection] ?? self.default
        guard pair.count == 2 else {
            throw SyncCryptoError.missingCollectionKeys
        }
        return try SyncKeyBundle(encryptionKeyBase64: pair[0], hmacKeyBase64: pair[1])
    }
}

public struct SyncedTab: Identifiable, Codable, Equatable, Hashable, Sendable {
    public internal(set) var id: String
    public let title: String
    public let url: URL
    public let iconURL: URL?
    public let lastUsed: Date?
    public let isPinned: Bool
    public let tabGroupName: String?

    public init(
        id: String,
        title: String,
        url: URL,
        iconURL: URL? = nil,
        lastUsed: Date?,
        isPinned: Bool = false,
        tabGroupName: String? = nil
    ) {
        self.id = id
        self.title = title
        self.url = url
        self.iconURL = iconURL
        self.lastUsed = lastUsed
        self.isPinned = isPinned
        self.tabGroupName = tabGroupName
    }

    public var displayTitle: String {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? (url.host ?? url.absoluteString) : trimmed
    }

    public var displayHost: String {
        url.host ?? url.absoluteString
    }
}

/// One window's tabs in tab bar order. A device's windows are ordered most recently used first.
public struct SyncedWindow: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let tabs: [SyncedTab]

    public init(id: String, tabs: [SyncedTab]) {
        self.id = id
        self.tabs = tabs
    }
}

public struct SyncedDeviceTabs: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public internal(set) var clientName: String
    public let modifiedAt: Date?
    public let windows: [SyncedWindow]
    /// The device's Mozilla Account device ID when it accepts the "close tabs" command, else `nil`.
    public internal(set) var closeTabsDeviceID: String?

    public init(
        id: String,
        clientName: String,
        modifiedAt: Date?,
        windows: [SyncedWindow],
        closeTabsDeviceID: String? = nil
    ) {
        self.id = id
        self.clientName = clientName
        self.modifiedAt = modifiedAt
        self.windows = windows
        self.closeTabsDeviceID = closeTabsDeviceID
    }
}

struct FxADeviceRecord: Decodable, Equatable, Sendable {
    let id: String
    let name: String?
    let isCurrentDevice: Bool?
    /// Device command name to that command's keys, a JSON string.
    let availableCommands: [String: String]?
}

/// Another device's entry in the Sync `clients` collection.
struct SyncClientRecord: Decodable, Equatable, Sendable, SyncRecord {
    let id: String
    var fxaDeviceId: String?
    var deleted: Bool?
}

/// This app's own entry in the Sync `clients` collection, which also names its Mozilla Account
/// device. The app says what it is; the client fills in the IDs before uploading.
public struct LocalDeviceInfo: Encodable, Sendable {
    var id = ""
    var fxaDeviceId = ""
    let name: String
    let type: String
    let formfactor: String
    let application: String
    let os = "iOS"
    let appPackage = Bundle.main.bundleIdentifier ?? ""
    let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""
    let commands: [String] = []
    let protocols = ["1.5"]

    public init(application: String, isTablet: Bool) {
        self.application = application
        name = "\(application) (\(isTablet ? "iPad" : "iPhone"))"
        type = isTablet ? "tablet" : "mobile"
        formfactor = isTablet ? "tablet" : "phone"
    }
}

public struct SyncedTabsFetchResult: Equatable, Sendable {
    /// `nil` when the tabs collection has not changed since `knownTabsCollectionModified`.
    public let devices: [SyncedDeviceTabs]?
    public let updatedCredentials: FxAAccountCredentials?
    public let tabsCollectionModified: Double?
}

enum ActiveDeviceFilter {
    /// Filters synced tab records down to devices that match an active Mozilla Account device,
    /// mirroring Firefox's `clients.sys.mjs` + `TabsStorage` reconciliation.
    static func filter(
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
            if let fxaID = client.fxaDeviceId, !fxaID.isEmpty {
                syncIDToFxAID[client.id] = fxaID
            }
        }

        // Keep only the most recently modified tabs record per active FxA device ID so
        // stale duplicate Sync client records from reinstalls do not duplicate a device.
        var bestByFxAID: [String: SyncedDeviceTabs] = [:]
        for device in devices {
            guard let fxaDevice = activeByFxAID[device.id]
                ?? syncIDToFxAID[device.id].flatMap({ activeByFxAID[$0] }) else {
                continue
            }

            var resolved = device
            if let name = TabsBSODecoder.sanitizeDisplayText(fxaDevice.name) {
                resolved.clientName = name
            }
            resolved.closeTabsDeviceID = fxaDevice.availableCommands?[CloseTabsCommand.name] != nil ? fxaDevice.id : nil

            if let existing = bestByFxAID[fxaDevice.id],
               (existing.modifiedAt ?? .distantPast) >= (resolved.modifiedAt ?? .distantPast) {
                continue
            }
            bestByFxAID[fxaDevice.id] = resolved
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

struct RawTabsRecord: Decodable, SyncRecord {
    let id: String
    let clientName: String?
    let deleted: Bool?
    let tabsDisabled: Bool?
    let tabs: [RawTabEntry]?
    let tabGroups: [String: RawTabGroup]?
    let windows: [String: RawTabWindow]?
}

struct RawTabWindow: Decodable {
    let index: Int?
}

struct RawTabGroup: Decodable {
    let name: String?
}

struct RawTabEntry: Decodable {
    let title: String?
    let urlHistory: [String]?
    let icon: String?
    let lastUsed: LenientInt?
    let pinned: Bool?
    let index: LenientInt?
    let tabGroupId: String?
    let windowId: String?
}

/// An integer that older Firefox clients occasionally serialized as a string.
/// Anything else decodes as `nil` instead of failing the whole record.
struct LenientInt: Decodable {
    let value: Int64?

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        value = (try? container.decode(Int64.self)) ?? (try? container.decode(String.self)).flatMap { Int64($0) }
    }
}

enum TabsBSODecoder {
    static func decryptCryptoKeys(bso: SyncBSO, rootKeyBundle: SyncKeyBundle) throws -> CryptoKeysPayload {
        guard bso.id == "keys" else {
            throw SyncCryptoError.recordIDMismatch(expected: "keys", actual: bso.id)
        }
        return try decryptRecord(bso, with: rootKeyBundle)
    }

    static func decryptClientRecord(bso: SyncBSO, clientsKeyBundle: SyncKeyBundle) throws -> SyncClientRecord? {
        let record: SyncClientRecord = try decryptRecord(bso, with: clientsKeyBundle)
        return record.deleted == true ? nil : record
    }

    /// A tab with what places it in its device: its position in the record, window, and tab bar index.
    private typealias ParsedTab = (offset: Int, windowID: String?, index: Int64?, tab: SyncedTab)

    static func decryptDeviceTabs(bso: SyncBSO, tabsKeyBundle: SyncKeyBundle) throws -> SyncedDeviceTabs? {
        let record: RawTabsRecord = try decryptRecord(bso, with: tabsKeyBundle)
        if record.deleted == true || record.tabsDisabled == true {
            return nil
        }

        var parsedTabs: [ParsedTab] = []
        for (offset, entry) in (record.tabs ?? []).enumerated() {
            guard let urlString = entry.urlHistory?.first,
                  let url = webURL(from: urlString, schemes: ["http", "https"]) else {
                continue
            }
            // Firefox desktop writes seconds since epoch; handle ms defensively if seen.
            let lastUsed = entry.lastUsed?.value.flatMap { seconds in
                seconds <= 0 ? nil : Date(
                    timeIntervalSince1970: seconds > 10_000_000_000 ? Double(seconds) / 1000 : Double(seconds)
                )
            }
            let tab = SyncedTab(
                id: "",
                title: sanitizeDisplayText(entry.title) ?? "",
                url: url,
                iconURL: entry.icon.flatMap { webURL(from: $0, schemes: ["https"]) },
                lastUsed: lastUsed,
                isPinned: entry.pinned ?? false,
                tabGroupName: sanitizeDisplayText(entry.tabGroupId.flatMap { record.tabGroups?[$0]?.name })
            )
            let windowID = entry.windowId.flatMap { $0.isEmpty ? nil : $0 }
            parsedTabs.append((offset, windowID, entry.index?.value, tab))
        }

        return SyncedDeviceTabs(
            id: record.id,
            clientName: sanitizeDisplayText(record.clientName) ?? "Firefox Device",
            modifiedAt: bso.modified.map { Date(timeIntervalSince1970: $0) },
            windows: organizeIntoWindows(recordID: record.id, parsedTabs: parsedTabs, rawWindows: record.windows ?? [:])
        )
    }

    private static func organizeIntoWindows(
        recordID: String,
        parsedTabs: [ParsedTab],
        rawWindows: [String: RawTabWindow]
    ) -> [SyncedWindow] {
        // Tabs without a window share one, listed last: "default" when no tab has a window.
        let buckets = Dictionary(grouping: parsedTabs) { $0.windowID }
        let fallbackID = buckets.keys.contains { $0 != nil } ? "other" : "default"

        // Order windows by Firefox's window index (lower = more recently used), falling back
        // to the most recently used tab in the window when window metadata is absent.
        let sortedWindowIDs = buckets.keys.sorted { lhsID, rhsID in
            guard let lhsID, let rhsID else {
                return lhsID != nil
            }
            let lhsIndex = rawWindows[lhsID].map { $0.index ?? 0 } ?? Int.max
            let rhsIndex = rawWindows[rhsID].map { $0.index ?? 0 } ?? Int.max
            if lhsIndex != rhsIndex {
                return lhsIndex < rhsIndex
            }
            let lhsRecent = buckets[lhsID]?.compactMap(\.tab.lastUsed).max() ?? .distantPast
            let rhsRecent = buckets[rhsID]?.compactMap(\.tab.lastUsed).max() ?? .distantPast
            if lhsRecent != rhsRecent {
                return lhsRecent > rhsRecent
            }
            return lhsID.localizedStandardCompare(rhsID) == .orderedAscending
        }

        return sortedWindowIDs.map { key in
            let windowID = key ?? fallbackID
            return SyncedWindow(
                id: windowID,
                tabs: assignStableIDs(recordID: recordID, windowID: windowID, tabs: sortTabsInWindow(buckets[key] ?? []))
            )
        }
    }

    /// Assigns deterministic per-window IDs after tabs are in display order so SwiftUI
    /// preserves row identity across syncs even when `lastUsed` order changes.
    private static func assignStableIDs(recordID: String, windowID: String, tabs: [SyncedTab]) -> [SyncedTab] {
        var countsByURL: [String: Int] = [:]
        return tabs.map { tab in
            let urlKey = tab.url.absoluteString
            let occurrence = countsByURL[urlKey, default: 0]
            countsByURL[urlKey] = occurrence + 1
            var tab = tab
            tab.id = "\(recordID)#\(windowID)#\(urlKey)#\(occurrence)"
            return tab
        }
    }

    private static func sortTabsInWindow(_ items: [ParsedTab]) -> [SyncedTab] {
        // Firefox Desktop omits `"index"` when a tab's 0-based position is 0 (serde skip_if_default),
        // so when any tab in the window carries an index, missing index means position 0.
        let hasTabIndices = items.contains { $0.index != nil }
        return items.sorted { lhs, rhs in
            if hasTabIndices {
                let lIndex = lhs.index ?? 0
                let rIndex = rhs.index ?? 0
                if lIndex != rIndex {
                    return lIndex < rIndex
                }
            }
            switch (lhs.tab.lastUsed, rhs.tab.lastUsed) {
            case let (l?, r?) where l != r:
                return l > r
            case (_?, nil):
                return true
            case (nil, _?):
                return false
            default:
                return lhs.offset < rhs.offset
            }
        }.map(\.tab)
    }

    /// Strips Unicode bidirectional override/isolate control characters and trims whitespace.
    /// Returns `nil` when nothing is left.
    static func sanitizeDisplayText(_ text: String?) -> String? {
        guard let text else { return nil }
        let filtered = text.unicodeScalars.filter { scalar in
            switch scalar.value {
            case 0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069:
                return false
            default:
                return true
            }
        }
        let sanitized = String(String.UnicodeScalarView(filtered)).trimmingCharacters(in: .whitespacesAndNewlines)
        return sanitized.isEmpty ? nil : sanitized
    }

    /// Decrypts a BSO's payload and checks that the record inside has the BSO's ID.
    private static func decryptRecord<Record: Decodable & SyncRecord>(
        _ bso: SyncBSO,
        with keyBundle: SyncKeyBundle
    ) throws -> Record {
        let envelope: EncryptedBSOPayload = try Data(bso.payload.utf8).decodedJSON()
        let plaintext = try keyBundle.decrypt(
            ciphertextBase64: envelope.ciphertext,
            ivBase64: envelope.iv,
            hmacHex: envelope.hmac
        )
        let record: Record = try plaintext.decodedJSON()
        guard record.id == bso.id else {
            throw SyncCryptoError.recordIDMismatch(expected: bso.id, actual: record.id)
        }
        return record
    }

    /// Tab URLs may be `http` or `https`; favicon URLs are loaded automatically, so only `https`.
    static func webURL(from rawString: String, schemes: Set<String>) -> URL? {
        guard let components = URLComponents(string: rawString), components.isWebURL(schemes: schemes) else {
            return nil
        }
        return components.url
    }
}

/// A decrypted Sync record, whose ID must match its BSO's.
protocol SyncRecord {
    var id: String { get }
}
