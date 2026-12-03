import CryptoKit
import Foundation

public struct FxAConfig: Equatable, Sendable {
    public let contentServerURL: URL
    public let authServerURL: URL
    public let oauthServerURL: URL
    public let profileServerURL: URL
    public let tokenServerURL: URL
    public let clientID: String
    public let redirectURI: String

    public static let firefoxIOS = FxAConfig(
        contentServerURL: URL(string: "https://accounts.firefox.com")!,
        authServerURL: URL(string: "https://api.accounts.firefox.com")!,
        oauthServerURL: URL(string: "https://oauth.accounts.firefox.com")!,
        profileServerURL: URL(string: "https://profile.accounts.firefox.com")!,
        tokenServerURL: URL(string: "https://token.services.mozilla.com/1.0/sync/1.5")!,
        clientID: "1b1a3e44c54fbb58",
        redirectURI: "urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"
    )

    public init(
        contentServerURL: URL,
        authServerURL: URL = URL(string: "https://api.accounts.firefox.com")!,
        oauthServerURL: URL,
        profileServerURL: URL,
        tokenServerURL: URL,
        clientID: String,
        redirectURI: String
    ) {
        self.contentServerURL = contentServerURL
        self.authServerURL = authServerURL
        self.oauthServerURL = oauthServerURL
        self.profileServerURL = profileServerURL
        self.tokenServerURL = tokenServerURL
        self.clientID = clientID
        self.redirectURI = redirectURI
    }
}

public enum FxAScope {
    public static let profile = "profile"
    public static let oldSync = "https://identity.mozilla.com/apps/oldsync"
}

public struct FxAPendingOAuthFlow: Sendable {
    public let state: String
    public let codeVerifier: String
    public let codeChallenge: String
    public let keysJWKParameter: String
    public let privateKey: P256.KeyAgreement.PrivateKey
    public let scopes: [String]

    public init(scopes: [String] = [FxAScope.profile, FxAScope.oldSync]) throws {
        self.state = Self.randomBase64URL(byteCount: 16)
        self.codeVerifier = Self.randomBase64URL(byteCount: 43)
        let challengeDigest = SHA256.hash(data: Data(codeVerifier.utf8))
        self.codeChallenge = Base64URL.encode(Data(challengeDigest))
        let key = P256.KeyAgreement.PrivateKey()
        self.privateKey = key
        self.keysJWKParameter = try ScopedKeysJWE.encodedKeysJWKParameter(from: key)
        self.scopes = scopes
    }

    public func authorizationURL(config: FxAConfig = .firefoxIOS) throws -> URL {
        var components = URLComponents(
            url: config.contentServerURL.appendingPathComponent("authorization"),
            resolvingAgainstBaseURL: false
        )
        components?.queryItems = [
            URLQueryItem(name: "action", value: "email"),
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: config.clientID),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "scope", value: scopes.joined(separator: " ")),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "code_challenge", value: codeChallenge),
            URLQueryItem(name: "access_type", value: "offline"),
            URLQueryItem(name: "keys_jwk", value: keysJWKParameter),
            URLQueryItem(name: "context", value: "oauth_webchannel_v1"),
            URLQueryItem(name: "service", value: "sync"),
            URLQueryItem(name: "entrypoint", value: "firefox-sync-tabs-ios"),
        ]
        guard let url = components?.url else {
            throw FxAClientError.invalidURL
        }
        return url
    }

    public struct ParsedPairingQR: Equatable, Sendable {
        public let channelID: String
        public let channelKey: String
        public let version: Int

        public var canonicalFragment: String {
            if version == 2 {
                return "channel_id=\(channelID)&channel_key=\(channelKey)&v=2"
            }
            return "channel_id=\(channelID)&channel_key=\(channelKey)"
        }
    }

    /// Strictly validates a Mozilla Accounts pairing QR URL (`https://accounts.firefox.com/pair#...`)
    /// and extracts only the validated fragment parameters (`channel_id`, `channel_key`, optional `v`).
    public static func parsePairingQR(_ scannedURL: URL, config: FxAConfig = .firefoxIOS) throws -> ParsedPairingQR {
        guard let components = URLComponents(url: scannedURL, resolvingAgainstBaseURL: false) else {
            throw FxAClientError.invalidPairingURL("Invalid pairing URL.")
        }
        guard components.scheme?.lowercased() == "https" else {
            throw FxAClientError.invalidPairingURL("Pairing URL must use HTTPS.")
        }
        guard components.user == nil, components.password == nil else {
            throw FxAClientError.invalidPairingURL("Pairing URL must not contain user credentials.")
        }
        guard components.host?.lowercased() == config.contentServerURL.host?.lowercased(),
              components.port == config.contentServerURL.port else {
            throw FxAClientError.invalidPairingURL(
                "QR code does not point to \(config.contentServerURL.host ?? "accounts.firefox.com")."
            )
        }
        guard components.path == "/pair" else {
            throw FxAClientError.invalidPairingURL("QR code is not a Mozilla Accounts pairing link (/pair).")
        }
        guard let rawFragment = components.percentEncodedFragment, !rawFragment.isEmpty else {
            throw FxAClientError.invalidPairingURL("Pairing QR code is missing channel parameters.")
        }

        var params: [String: String] = [:]
        for pair in rawFragment.split(separator: "&", omittingEmptySubsequences: false) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else {
                throw FxAClientError.invalidPairingURL("Malformed pairing QR fragment.")
            }
            let key = String(parts[0])
            let value = String(parts[1])
            guard params[key] == nil else {
                throw FxAClientError.invalidPairingURL("Duplicate parameter '\(key)' in pairing QR.")
            }
            params[key] = value
        }

        let allowedKeys: Set<String> = ["channel_id", "channel_key", "v"]
        guard Set(params.keys).isSubset(of: allowedKeys) else {
            throw FxAClientError.invalidPairingURL("Pairing QR contains unexpected parameters.")
        }

        guard let channelID = params["channel_id"], isValidPairingToken(channelID),
              let channelKey = params["channel_key"], isValidPairingToken(channelKey) else {
            throw FxAClientError.invalidPairingURL("Pairing QR has invalid or missing channel_id/channel_key.")
        }

        let version: Int
        if let vStr = params["v"] {
            if vStr == "2" {
                version = 2
            } else if vStr == "1" {
                version = 1
            } else {
                throw FxAClientError.invalidPairingURL("Unsupported pairing QR version: \(vStr).")
            }
        } else {
            version = 1
        }

        return ParsedPairingQR(channelID: channelID, channelKey: channelKey, version: version)
    }

    /// Rebuilds a canonical pairing URL from `config.contentServerURL` and validated fragment fields only.
    public func pairingWebViewURL(from scannedURL: URL, config: FxAConfig = .firefoxIOS) throws -> (url: URL, isV2: Bool) {
        let parsed = try Self.parsePairingQR(scannedURL, config: config)

        if parsed.version == 2 {
            var components = URLComponents(
                url: config.contentServerURL.appendingPathComponent("pair"),
                resolvingAgainstBaseURL: false
            )
            components?.queryItems = [
                URLQueryItem(name: "embed", value: "customtab"),
            ]
            components?.percentEncodedFragment = parsed.canonicalFragment
            guard let url = components?.url else {
                throw FxAClientError.invalidURL
            }
            return (url, true)
        }

        // Pairing v1: canonical /pair/supp with our OAuth query parameters and the validated fragment.
        var components = URLComponents(
            url: config.contentServerURL.appendingPathComponent("pair/supp"),
            resolvingAgainstBaseURL: false
        )
        components?.queryItems = [
            URLQueryItem(name: "client_id", value: config.clientID),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "scope", value: scopes.joined(separator: " ")),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
            URLQueryItem(name: "code_challenge", value: codeChallenge),
            URLQueryItem(name: "access_type", value: "offline"),
            URLQueryItem(name: "keys_jwk", value: keysJWKParameter),
            URLQueryItem(name: "context", value: "oauth_webchannel_v1"),
            URLQueryItem(name: "service", value: "sync"),
            URLQueryItem(name: "entrypoint", value: "firefox-sync-tabs-ios"),
        ]
        components?.percentEncodedFragment = parsed.canonicalFragment
        guard let url = components?.url else {
            throw FxAClientError.invalidURL
        }
        return (url, false)
    }

    private static func isValidPairingToken(_ value: String) -> Bool {
        guard (1...256).contains(value.count) else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar >= "A" && scalar <= "Z") ||
            (scalar >= "a" && scalar <= "z") ||
            (scalar >= "0" && scalar <= "9") ||
            scalar == "-" || scalar == "_"
        }
    }

    public var pairingStartParameters: [String: String] {
        [
            "state": state,
            "scope": scopes.joined(separator: " "),
            "code_challenge": codeChallenge,
            "code_challenge_method": "S256",
            "keys_jwk": keysJWKParameter,
        ]
    }

    private static func randomBase64URL(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        for i in bytes.indices {
            bytes[i] = UInt8.random(in: 0...255)
        }
        return Base64URL.encode(Data(bytes))
    }
}

public enum FxAWebChannelMessage: Equatable, Sendable {
    case fxaStatus(messageID: Int)
    case canLinkAccount(messageID: Int)
    case pairOAuthStart(messageID: Int)
    case oauthLogin(code: String, state: String)

    private static let maxSerializedDetailBytes = 64 * 1024

    /// Parses a `WebChannelMessageToChrome` payload forwarded from `WKScriptMessage.body`.
    /// Mozilla Accounts sends `detail` as a JS object when `navigator.userAgent` includes `fxios`,
    /// and as a JSON-encoded string otherwise (including default `WKWebView` user agents).
    public static func parse(scriptMessageBody body: Any) -> FxAWebChannelMessage? {
        guard let envelope = body as? [String: Any],
              let detail = parseDetail(envelope["detail"]),
              detail["id"] as? String == "account_updates",
              let msg = detail["message"] as? [String: Any],
              let command = msg["command"] as? String else {
            return nil
        }

        switch command {
        case "fxaccounts:fxa_status":
            guard let messageID = parseMessageID(msg["messageId"]) else { return nil }
            return .fxaStatus(messageID: messageID)
        case "fxaccounts:can_link_account":
            guard let messageID = parseMessageID(msg["messageId"]) else { return nil }
            return .canLinkAccount(messageID: messageID)
        case "fxaccounts:pair_oauth_start":
            guard let messageID = parseMessageID(msg["messageId"]) else { return nil }
            return .pairOAuthStart(messageID: messageID)
        case "fxaccounts:oauth_login":
            guard let data = msg["data"] as? [String: Any],
                  let code = data["code"] as? String, !code.isEmpty,
                  let state = data["state"] as? String, !state.isEmpty else {
                return nil
            }
            return .oauthLogin(code: code, state: state)
        default:
            return nil
        }
    }

    private static func parseDetail(_ rawDetail: Any?) -> [String: Any]? {
        if let dict = rawDetail as? [String: Any] {
            return dict
        }
        if let jsonString = rawDetail as? String,
           jsonString.utf8.count <= maxSerializedDetailBytes,
           let data = jsonString.data(using: .utf8),
           let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return parsed
        }
        return nil
    }

    private static func parseMessageID(_ value: Any?) -> Int? {
        if value is Bool { return nil }
        if let intValue = value as? Int { return intValue }
        if let stringValue = value as? String { return Int(stringValue) }
        return nil
    }
}

public struct FxAAccountCredentials: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let refreshToken: String
    public let syncKey: ScopedKey
    public let email: String?
    public let displayName: String?
    public let fxaDeviceID: String?
    public let syncClientID: String?
    public let lastClientUploadAt: Date?

    public init(
        refreshToken: String,
        syncKey: ScopedKey,
        email: String? = nil,
        displayName: String? = nil,
        fxaDeviceID: String? = nil,
        syncClientID: String? = nil,
        lastClientUploadAt: Date? = nil
    ) {
        self.refreshToken = refreshToken
        self.syncKey = syncKey
        self.email = email
        self.displayName = displayName
        self.fxaDeviceID = fxaDeviceID
        self.syncClientID = syncClientID
        self.lastClientUploadAt = lastClientUploadAt
    }

    public func updatingDeviceRegistration(
        fxaDeviceID: String?,
        syncClientID: String?,
        lastClientUploadAt: Date?
    ) -> FxAAccountCredentials {
        FxAAccountCredentials(
            refreshToken: refreshToken,
            syncKey: syncKey,
            email: email,
            displayName: displayName,
            fxaDeviceID: fxaDeviceID,
            syncClientID: syncClientID,
            lastClientUploadAt: lastClientUploadAt
        )
    }

    public var description: String {
        "FxAAccountCredentials(email: \(email ?? "<none>"), syncKey: \(syncKey), refreshToken: <redacted>)"
    }

    public var debugDescription: String { description }
}

public enum FxAClientError: Error, LocalizedError, Equatable {
    case invalidURL
    case invalidPairingURL(String)
    case oauthStateMismatch
    case missingRefreshToken
    case missingScopedKeys
    case missingOldSyncKey
    case insecureStorageEndpoint
    case responseTooLarge
    case httpError(statusCode: Int, message: String)
    case unauthorized
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Could not construct Mozilla Accounts URL."
        case .invalidPairingURL(let reason):
            return reason
        case .oauthStateMismatch:
            return "Sign-in state did not match the pending OAuth request."
        case .missingRefreshToken:
            return "Mozilla Accounts did not return a refresh token."
        case .missingScopedKeys:
            return "Mozilla Accounts did not return Sync encryption keys."
        case .missingOldSyncKey:
            return "Sync encryption key (oldsync) was missing from the returned key bundle."
        case .insecureStorageEndpoint:
            return "Mozilla Tokenserver returned a non-HTTPS or invalid storage endpoint."
        case .responseTooLarge:
            return "Mozilla server response exceeded the maximum expected size."
        case .httpError(let statusCode, let message):
            return "Server returned HTTP \(statusCode): \(message)"
        case .unauthorized:
            return "Your Mozilla session expired or was revoked. Please sign in again."
        case .invalidResponse:
            return "Unexpected response from Mozilla servers."
        }
    }
}

private final class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Refuse all redirects on authenticated FxA / Tokenserver / Sync API requests
        // so Authorization and X-KeyID headers are never forwarded to another origin.
        completionHandler(nil)
    }
}

public actor FirefoxSyncClient {
    private static let maxControlResponseBytes = 512 * 1024
    private static let maxTabsResponseBytes = 8 * 1024 * 1024
    private static let minValidServerTimestamp: Double = 1_577_836_800 // 2020-01-01
    private static let maxValidServerTimestamp: Double = 4_102_444_800 // 2100-01-01
    private static let clientRecordTTLSeconds = 15_552_000 // 180 days, matches Firefox CLIENTS_TTL
    private static let clientRecordRefreshIntervalSeconds: TimeInterval = 604_800 // 7 days

    private struct CachedStorageSession {
        let refreshTokenHash: Data
        let token: TokenserverResponse
        let expiresAt: Date
        let cryptoKeys: CryptoKeysPayload
    }

    private let config: FxAConfig
    private let injectedSession: URLSession?
    // Created lazily on the actor's executor: building a URLSession performs I/O, and the
    // initializer runs synchronously on the caller's thread (often the main actor).
    private lazy var session: URLSession = injectedSession ?? Self.makeDefaultSession()
    private var clockSkewSeconds: Int64 = 0
    private var cachedStorage: CachedStorageSession?

    public init(config: FxAConfig = .firefoxIOS, session: URLSession? = nil) {
        self.config = config
        self.injectedSession = session
    }

    private static func makeDefaultSession() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: configuration, delegate: NoRedirectSessionDelegate(), delegateQueue: nil)
    }

    public func completeOAuthFlow(
        code: String,
        state: String,
        pendingFlow: FxAPendingOAuthFlow
    ) async throws -> FxAAccountCredentials {
        guard state == pendingFlow.state else {
            throw FxAClientError.oauthStateMismatch
        }

        let tokenURL = config.oauthServerURL.appendingPathComponent("v1/token")
        let body: [String: Any] = [
            "grant_type": "authorization_code",
            "client_id": config.clientID,
            "code": code,
            "code_verifier": pendingFlow.codeVerifier,
        ]
        let tokenResponse: OAuthTokenResponse = try await postJSON(url: tokenURL, body: body)

        // Destroy the initial broad access token, matching mozilla/application-services.
        await destroyAccessTokenQuietly(tokenResponse.accessToken)

        guard let refreshToken = tokenResponse.refreshToken, !refreshToken.isEmpty else {
            throw FxAClientError.missingRefreshToken
        }

        do {
            guard let keysJWE = tokenResponse.keysJWE else {
                throw FxAClientError.missingScopedKeys
            }

            let scopedKeys = try ScopedKeysJWE.decryptScopedKeys(
                compactJWE: keysJWE,
                privateKey: pendingFlow.privateKey
            )
            guard let oldSyncKey = scopedKeys[FxAScope.oldSync] else {
                throw FxAClientError.missingOldSyncKey
            }
            guard oldSyncKey.kty == "oct",
                  oldSyncKey.scope == FxAScope.oldSync,
                  Self.isSafeHeaderToken(oldSyncKey.kid),
                  (try oldSyncKey.keyBytes()).count == 64 else {
                throw JWEError.invalidScopedKey
            }

            let profile = try? await fetchProfile(refreshToken: refreshToken)
            return FxAAccountCredentials(
                refreshToken: refreshToken,
                syncKey: oldSyncKey,
                email: profile?.email,
                displayName: profile?.displayName
            )
        } catch {
            // Avoid leaving an orphaned full-Sync refresh token on Mozilla's servers.
            _ = await destroyRefreshToken(refreshToken)
            throw error
        }
    }

    public func fetchSyncedTabs(
        credentials: FxAAccountCredentials,
        localDevice: LocalDeviceInfo? = nil,
        knownTabsCollectionModified: Double? = nil,
        forceFullFetch: Bool = true
    ) async throws -> SyncedTabsFetchResult {
        let storageSession = try await activeStorageSession(credentials: credentials)
        let tokenServerResponse = storageSession.token
        let cryptoKeys = storageSession.cryptoKeys

        // Register a minimal FxA device + Sync `clients` record (and refresh it weekly) so
        // Firefox Desktop sees `numClients > 1` and enables its 5-second tab quick-write.
        var workingCredentials = credentials
        var updatedCredentials: FxAAccountCredentials?
        if let localDevice {
            if let refreshed = await ensureClientRegistered(
                credentials: workingCredentials,
                localDevice: localDevice,
                apiEndpoint: tokenServerResponse.apiEndpoint,
                token: tokenServerResponse,
                cryptoKeys: cryptoKeys
            ) {
                workingCredentials = refreshed
                updatedCredentials = refreshed
            }
        }

        let collections = try? await fetchInfoCollections(
            apiEndpoint: tokenServerResponse.apiEndpoint,
            token: tokenServerResponse
        )
        let currentTabsModified = collections?["tabs"]
        if !forceFullFetch,
           let knownTabsCollectionModified,
           let currentTabsModified,
           currentTabsModified <= knownTabsCollectionModified {
            return SyncedTabsFetchResult(
                devices: [],
                updatedCredentials: updatedCredentials,
                tabsCollectionModified: currentTabsModified,
                didSkipUnchanged: true
            )
        }

        async let activeFxADevicesTask = fetchActiveFxADevices(refreshToken: credentials.refreshToken)

        let tabsKeyBundle = try cryptoKeys.keyBundle(for: "tabs")
        let tabsURL = try Self.validatedStorageURL(
            apiEndpoint: tokenServerResponse.apiEndpoint,
            path: "storage/tabs",
            queryItems: [URLQueryItem(name: "full", value: "1")]
        )
        let tabsData = try await hawkRequest(
            method: "GET",
            url: tabsURL,
            token: tokenServerResponse,
            maxBytes: Self.maxTabsResponseBytes
        )
        let bsos = try JSONDecoder().decode([SyncBSO].self, from: tabsData)

        var devices: [SyncedDeviceTabs] = []
        var firstDecodeError: Error?
        var succeededCount = 0
        for bso in bsos {
            do {
                let maybeDevice = try TabsBSODecoder.decryptDeviceTabs(bso: bso, tabsKeyBundle: tabsKeyBundle)
                succeededCount += 1
                if let device = maybeDevice, !device.tabs.isEmpty {
                    devices.append(device)
                }
            } catch {
                // Isolate individual malformed/corrupt tab BSOs so one bad device record
                // does not block viewing other devices' tabs.
                if firstDecodeError == nil {
                    firstDecodeError = error
                }
            }
        }
        if !bsos.isEmpty, succeededCount == 0, let firstDecodeError {
            throw firstDecodeError
        }

        let activeFxADevices = try await activeFxADevicesTask
        let syncClients = try await fetchSyncClients(
            apiEndpoint: tokenServerResponse.apiEndpoint,
            token: tokenServerResponse,
            cryptoKeys: cryptoKeys
        )

        let filtered = ActiveDeviceFilter.filter(
            devices: devices,
            fxaDevices: activeFxADevices,
            syncClients: syncClients
        )
        return SyncedTabsFetchResult(
            devices: filtered,
            updatedCredentials: updatedCredentials,
            tabsCollectionModified: currentTabsModified,
            didSkipUnchanged: false
        )
    }

    /// Asks another device to close its tabs with these exact URLs, using the Mozilla Accounts
    /// "close tabs" device command. The device closes them the next time it is online.
    public func closeTabs(
        urls: [URL],
        onDevice fxaDeviceID: String,
        credentials: FxAAccountCredentials
    ) async throws {
        let devices = try await fetchActiveFxADevices(refreshToken: credentials.refreshToken)
        guard let commandKeys = devices.first(where: { $0.id == fxaDeviceID })?
            .availableCommands?[CloseTabsCommand.name] else {
            throw CloseTabsCommandError.unsupportedDevice
        }
        let payload = try CloseTabsCommand.encryptedPayload(
            urls: urls,
            commandKeys: commandKeys,
            syncKey: credentials.syncKey
        )

        let url = config.authServerURL.appendingPathComponent("v1/account/devices/invoke_command")
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(credentials.refreshToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "command": CloseTabsCommand.name,
            "target": fxaDeviceID,
            "payload": payload,
            "ttl": CloseTabsCommand.ttlSeconds,
        ] as [String: Any])
        let (data, response) = try await performRequest(request, maxBytes: Self.maxControlResponseBytes)
        try validateHTTP(response: response, data: data)
    }

    public func clearCachedSession() {
        cachedStorage = nil
    }

    /// Best-effort cleanup of this device's `storage/clients/<id>` record on sign-out
    /// before revoking the OAuth refresh token.
    public func deleteSyncClientRecord(credentials: FxAAccountCredentials) async {
        guard let syncClientID = credentials.syncClientID,
              Self.isValidSyncRecordID(syncClientID) else {
            return
        }
        guard let storageSession = try? await activeStorageSession(credentials: credentials),
              let url = try? Self.validatedStorageURL(
                  apiEndpoint: storageSession.token.apiEndpoint,
                  path: "storage/clients/\(syncClientID)"
              ) else {
            return
        }
        _ = try? await hawkRequest(
            method: "DELETE",
            url: url,
            token: storageSession.token,
            maxBytes: Self.maxControlResponseBytes
        )
    }

    /// Revokes the OAuth refresh token on Mozilla's servers. Returns `true` if revocation succeeded.
    public func destroyRefreshToken(_ refreshToken: String) async -> Bool {
        cachedStorage = nil
        let url = config.oauthServerURL.appendingPathComponent("v1/destroy")
        let body: [String: Any] = ["refresh_token": refreshToken]
        do {
            _ = try await postJSONRaw(url: url, body: body, maxBytes: Self.maxControlResponseBytes)
            return true
        } catch {
            return false
        }
    }

    public static func validatedStorageURL(
        apiEndpoint: String,
        path: String,
        queryItems: [URLQueryItem] = []
    ) throws -> URL {
        guard let baseComponents = URLComponents(string: apiEndpoint),
              baseComponents.scheme?.lowercased() == "https",
              let host = baseComponents.host, !host.isEmpty,
              baseComponents.user == nil,
              baseComponents.password == nil,
              baseComponents.query == nil,
              baseComponents.fragment == nil else {
            throw FxAClientError.insecureStorageEndpoint
        }
        let base = apiEndpoint.hasSuffix("/") ? apiEndpoint : apiEndpoint + "/"
        guard let url = URL(string: base + path) else {
            throw FxAClientError.invalidURL
        }
        guard !queryItems.isEmpty else { return url }
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        components?.queryItems = queryItems
        guard let finalURL = components?.url else {
            throw FxAClientError.invalidURL
        }
        return finalURL
    }

    public static func isSafeHeaderToken(_ value: String) -> Bool {
        !value.isEmpty && !value.unicodeScalars.contains { scalar in
            scalar.value < 0x20 || scalar.value == 0x7f
        }
    }

    public static func safeClockSkew(serverTimestampHeader: String?, now: Date = Date()) -> Int64? {
        guard let raw = serverTimestampHeader,
              let serverSeconds = Double(raw),
              serverSeconds.isFinite,
              serverSeconds >= minValidServerTimestamp,
              serverSeconds <= maxValidServerTimestamp else {
            return nil
        }
        return Int64(serverSeconds.rounded()) - Int64(now.timeIntervalSince1970)
    }

    public static func isValidSyncRecordID(_ value: String) -> Bool {
        guard (1...64).contains(value.count) else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar >= "A" && scalar <= "Z") ||
            (scalar >= "a" && scalar <= "z") ||
            (scalar >= "0" && scalar <= "9") ||
            scalar == "-" || scalar == "_"
        }
    }

    public static func randomSyncClientID() -> String {
        var bytes = [UInt8](repeating: 0, count: 9) // 9 bytes -> 12 base64url chars (standard Sync GUID)
        for i in bytes.indices {
            bytes[i] = UInt8.random(in: 0...255)
        }
        return Base64URL.encode(Data(bytes))
    }

    // MARK: - Private HTTP Helpers

    private static let idleDeviceCutoffDays: Double = 21

    private func activeStorageSession(credentials: FxAAccountCredentials) async throws -> CachedStorageSession {
        let tokenHash = Data(SHA256.hash(data: Data(credentials.refreshToken.utf8)))
        if let cached = cachedStorage,
           cached.refreshTokenHash == tokenHash,
           cached.expiresAt > Date().addingTimeInterval(30) {
            return cached
        }

        let accessToken = try await mintAccessToken(
            refreshToken: credentials.refreshToken,
            scope: FxAScope.oldSync,
            ttl: 300
        )
        let tokenServerResponse = try await fetchTokenserverToken(
            accessToken: accessToken,
            keyID: credentials.syncKey.kid
        )
        let rootKeyBundle = try SyncKeyBundle(kSyncBase64URL: credentials.syncKey.k)
        let cryptoKeysURL = try Self.validatedStorageURL(
            apiEndpoint: tokenServerResponse.apiEndpoint,
            path: "storage/crypto/keys"
        )
        let cryptoKeysData = try await hawkRequest(
            method: "GET",
            url: cryptoKeysURL,
            token: tokenServerResponse,
            maxBytes: Self.maxControlResponseBytes
        )
        let cryptoKeysBSO = try JSONDecoder().decode(SyncBSO.self, from: cryptoKeysData)
        let cryptoKeys = try TabsBSODecoder.decryptCryptoKeys(bso: cryptoKeysBSO, rootKeyBundle: rootKeyBundle)

        let ttl = max(60, min(tokenServerResponse.duration, 3600))
        let session = CachedStorageSession(
            refreshTokenHash: tokenHash,
            token: tokenServerResponse,
            expiresAt: Date().addingTimeInterval(TimeInterval(ttl)),
            cryptoKeys: cryptoKeys
        )
        cachedStorage = session
        return session
    }

    private func ensureClientRegistered(
        credentials: FxAAccountCredentials,
        localDevice: LocalDeviceInfo,
        apiEndpoint: String,
        token: TokenserverResponse,
        cryptoKeys: CryptoKeysPayload
    ) async -> FxAAccountCredentials? {
        let now = Date()
        let needsUpload: Bool
        if credentials.fxaDeviceID == nil || credentials.syncClientID == nil {
            needsUpload = true
        } else if let lastUpload = credentials.lastClientUploadAt {
            needsUpload = now.timeIntervalSince(lastUpload) >= Self.clientRecordRefreshIntervalSeconds
        } else {
            needsUpload = true
        }
        guard needsUpload else { return nil }

        do {
            let fxaDeviceID = try await registerFxADevice(
                refreshToken: credentials.refreshToken,
                existingDeviceID: credentials.fxaDeviceID,
                localDevice: localDevice
            )
            let syncClientID = credentials.syncClientID ?? Self.randomSyncClientID()
            guard Self.isValidSyncRecordID(syncClientID) else {
                return nil
            }
            try await putSyncClientRecord(
                syncClientID: syncClientID,
                fxaDeviceID: fxaDeviceID,
                localDevice: localDevice,
                apiEndpoint: apiEndpoint,
                token: token,
                cryptoKeys: cryptoKeys
            )
            return credentials.updatingDeviceRegistration(
                fxaDeviceID: fxaDeviceID,
                syncClientID: syncClientID,
                lastClientUploadAt: now
            )
        } catch {
            // Never block tab fetching if device registration fails transiently.
            return nil
        }
    }

    private func registerFxADevice(
        refreshToken: String,
        existingDeviceID: String?,
        localDevice: LocalDeviceInfo
    ) async throws -> String {
        let url = config.authServerURL.appendingPathComponent("v1/account/device")
        var body: [String: Any] = [
            "name": localDevice.name,
            "type": localDevice.type,
        ]
        if let existingDeviceID, !existingDeviceID.isEmpty {
            body["id"] = existingDeviceID
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(refreshToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await performRequest(request, maxBytes: Self.maxControlResponseBytes)
        try validateHTTP(response: response, data: data)
        let decoded = try JSONDecoder().decode(RegisterDeviceResponse.self, from: data)
        guard !decoded.id.isEmpty else {
            throw FxAClientError.invalidResponse
        }
        return decoded.id
    }

    private func putSyncClientRecord(
        syncClientID: String,
        fxaDeviceID: String,
        localDevice: LocalDeviceInfo,
        apiEndpoint: String,
        token: TokenserverResponse,
        cryptoKeys: CryptoKeysPayload
    ) async throws {
        let clientsKeyBundle = try cryptoKeys.keyBundle(for: "clients")
        let outgoingRecord = OutgoingClientRecord(
            id: syncClientID,
            name: localDevice.name,
            type: localDevice.type,
            commands: [],
            version: localDevice.version,
            protocols: ["1.5"],
            os: localDevice.os,
            appPackage: localDevice.appPackage,
            application: localDevice.application,
            formfactor: localDevice.formFactor,
            fxaDeviceId: fxaDeviceID
        )
        let plaintext = try JSONEncoder().encode(outgoingRecord)
        let encrypted = try clientsKeyBundle.encrypt(plaintext)
        let encryptedPayloadData = try JSONEncoder().encode(encrypted)
        guard let encryptedPayloadString = String(data: encryptedPayloadData, encoding: .utf8) else {
            throw SyncCryptoError.invalidUTF8
        }
        let bso = OutgoingSyncBSO(
            id: syncClientID,
            payload: encryptedPayloadString,
            ttl: Self.clientRecordTTLSeconds
        )
        let bsoBody = try JSONEncoder().encode(bso)
        let url = try Self.validatedStorageURL(
            apiEndpoint: apiEndpoint,
            path: "storage/clients/\(syncClientID)"
        )
        _ = try await hawkRequest(
            method: "PUT",
            url: url,
            token: token,
            body: bsoBody,
            contentType: "application/json",
            maxBytes: Self.maxControlResponseBytes
        )
    }

    private func fetchInfoCollections(
        apiEndpoint: String,
        token: TokenserverResponse
    ) async throws -> [String: Double] {
        let url = try Self.validatedStorageURL(
            apiEndpoint: apiEndpoint,
            path: "info/collections"
        )
        let data = try await hawkRequest(
            method: "GET",
            url: url,
            token: token,
            maxBytes: Self.maxControlResponseBytes
        )
        return try JSONDecoder().decode([String: Double].self, from: data)
    }

    private func fetchActiveFxADevices(refreshToken: String) async throws -> [FxADeviceRecord] {
        var components = URLComponents(
            url: config.authServerURL.appendingPathComponent("v1/account/devices"),
            resolvingAgainstBaseURL: false
        )
        let cutoffMillis = max(
            Int64(0),
            Int64(((Date().timeIntervalSince1970 - Self.idleDeviceCutoffDays * 86_400) * 1000.0).rounded())
        )
        components?.queryItems = [
            URLQueryItem(name: "filterIdleDevicesTimestamp", value: String(cutoffMillis)),
        ]
        guard let url = components?.url else {
            throw FxAClientError.invalidURL
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(refreshToken)", forHTTPHeaderField: "Authorization")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await performRequest(request, maxBytes: Self.maxControlResponseBytes)
        try validateHTTP(response: response, data: data)
        return try JSONDecoder().decode([FxADeviceRecord].self, from: data)
    }

    private func fetchSyncClients(
        apiEndpoint: String,
        token: TokenserverResponse,
        cryptoKeys: CryptoKeysPayload
    ) async throws -> [SyncClientRecord] {
        let clientsKeyBundle = try cryptoKeys.keyBundle(for: "clients")
        let clientsURL = try Self.validatedStorageURL(
            apiEndpoint: apiEndpoint,
            path: "storage/clients",
            queryItems: [URLQueryItem(name: "full", value: "1")]
        )
        let clientsData: Data
        do {
            clientsData = try await hawkRequest(
                method: "GET",
                url: clientsURL,
                token: token,
                maxBytes: Self.maxControlResponseBytes
            )
        } catch let FxAClientError.httpError(statusCode, _) where statusCode == 404 {
            return []
        }
        let bsos = try JSONDecoder().decode([SyncBSO].self, from: clientsData)
        var records: [SyncClientRecord] = []
        for bso in bsos {
            if let record = try? TabsBSODecoder.decryptClientRecord(bso: bso, clientsKeyBundle: clientsKeyBundle) {
                records.append(record)
            }
        }
        return records
    }

    private func fetchProfile(refreshToken: String) async throws -> ProfileResponse {
        let accessToken = try await mintAccessToken(
            refreshToken: refreshToken,
            scope: FxAScope.profile,
            ttl: 300
        )
        let url = config.profileServerURL.appendingPathComponent("v1/profile")
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await performRequest(request, maxBytes: Self.maxControlResponseBytes)
        try validateHTTP(response: response, data: data)
        return try JSONDecoder().decode(ProfileResponse.self, from: data)
    }

    private func mintAccessToken(refreshToken: String, scope: String, ttl: Int) async throws -> String {
        let tokenURL = config.oauthServerURL.appendingPathComponent("v1/token")
        let body: [String: Any] = [
            "grant_type": "refresh_token",
            "client_id": config.clientID,
            "refresh_token": refreshToken,
            "scope": scope,
            "ttl": ttl,
        ]
        let response: OAuthTokenResponse = try await postJSON(url: tokenURL, body: body)
        return response.accessToken
    }

    private func destroyAccessTokenQuietly(_ token: String) async {
        let url = config.oauthServerURL.appendingPathComponent("v1/destroy")
        _ = try? await postJSONRaw(url: url, body: ["token": token], maxBytes: Self.maxControlResponseBytes)
    }

    private func fetchTokenserverToken(accessToken: String, keyID: String) async throws -> TokenserverResponse {
        guard Self.isSafeHeaderToken(keyID) else {
            throw JWEError.invalidScopedKey
        }
        var request = URLRequest(url: config.tokenServerURL)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue(keyID, forHTTPHeaderField: "X-KeyID")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await performRequest(request, maxBytes: Self.maxControlResponseBytes)
        if let http = response as? HTTPURLResponse,
           let skew = Self.safeClockSkew(serverTimestampHeader: http.value(forHTTPHeaderField: "X-Timestamp")) {
            clockSkewSeconds = skew
        }
        try validateHTTP(response: response, data: data)
        return try JSONDecoder().decode(TokenserverResponse.self, from: data)
    }

    private func hawkRequest(
        method: String,
        url: URL,
        token: TokenserverResponse,
        body: Data? = nil,
        contentType: String? = nil,
        maxBytes: Int,
        allowRetry: Bool = true
    ) async throws -> Data {
        let ts = max(Int64(1), Int64(Date().timeIntervalSince1970) + clockSkewSeconds)
        let authHeader = try HawkAuth.authorizationHeader(
            method: method,
            url: url,
            id: token.id,
            key: token.key,
            timestamp: ts,
            nonce: HawkAuth.randomNonce()
        )
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue(authHeader, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let contentType {
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        if let body {
            request.httpBody = body
        }

        let (data, response) = try await performRequest(request, maxBytes: maxBytes)
        guard let http = response as? HTTPURLResponse else {
            throw FxAClientError.invalidResponse
        }
        if http.statusCode == 401 {
            if allowRetry,
               let skew = Self.safeClockSkew(serverTimestampHeader: http.value(forHTTPHeaderField: "X-Weave-Timestamp")) {
                clockSkewSeconds = skew
                return try await hawkRequest(
                    method: method,
                    url: url,
                    token: token,
                    body: body,
                    contentType: contentType,
                    maxBytes: maxBytes,
                    allowRetry: false
                )
            }
            cachedStorage = nil
        }
        try validateHTTP(response: response, data: data)
        return data
    }

    private func postJSON<T: Decodable>(url: URL, body: [String: Any]) async throws -> T {
        let data = try await postJSONRaw(url: url, body: body, maxBytes: Self.maxControlResponseBytes)
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func postJSONRaw(url: URL, body: [String: Any], maxBytes: Int) async throws -> Data {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await performRequest(request, maxBytes: maxBytes)
        try validateHTTP(response: response, data: data)
        return data
    }

    private func performRequest(_ request: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse) {
        let (data, response) = try await session.data(for: request)
        guard data.count <= maxBytes else {
            throw FxAClientError.responseTooLarge
        }
        return (data, response)
    }

    private func validateHTTP(response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw FxAClientError.invalidResponse
        }
        guard (200...299).contains(http.statusCode) else {
            if http.statusCode == 401 {
                throw FxAClientError.unauthorized
            }
            if let errorJSON = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let errno = errorJSON["errno"] as? Int {
                if errno == 108 || errno == 110 {
                    throw FxAClientError.unauthorized
                }
                throw FxAClientError.httpError(
                    statusCode: http.statusCode,
                    message: "Mozilla error code \(errno)."
                )
            }
            let statusText = HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            throw FxAClientError.httpError(statusCode: http.statusCode, message: statusText)
        }
    }
}

private struct OAuthTokenResponse: Decodable {
    let accessToken: String
    let refreshToken: String?
    let keysJWE: String?
    let scope: String
    let expiresIn: Int?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case keysJWE = "keys_jwe"
        case scope
        case expiresIn = "expires_in"
    }
}

private struct TokenserverResponse: Decodable {
    let id: String
    let key: String
    let apiEndpoint: String
    let duration: Int

    enum CodingKeys: String, CodingKey {
        case id
        case key
        case apiEndpoint = "api_endpoint"
        case duration
    }
}

private struct ProfileResponse: Decodable {
    let uid: String
    let email: String
    let displayName: String?
}

private struct RegisterDeviceResponse: Decodable {
    let id: String
}
