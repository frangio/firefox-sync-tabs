import CryptoKit
import Foundation

public struct FxAConfig: Equatable, Sendable {
    public let contentServerURL: URL
    public let oauthServerURL: URL
    public let profileServerURL: URL
    public let tokenServerURL: URL
    public let clientID: String
    public let redirectURI: String

    public static let firefoxIOS = FxAConfig(
        contentServerURL: URL(string: "https://accounts.firefox.com")!,
        oauthServerURL: URL(string: "https://oauth.accounts.firefox.com")!,
        profileServerURL: URL(string: "https://profile.accounts.firefox.com")!,
        tokenServerURL: URL(string: "https://token.services.mozilla.com/1.0/sync/1.5")!,
        clientID: "1b1a3e44c54fbb58",
        redirectURI: "urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"
    )

    public init(
        contentServerURL: URL,
        oauthServerURL: URL,
        profileServerURL: URL,
        tokenServerURL: URL,
        clientID: String,
        redirectURI: String
    ) {
        self.contentServerURL = contentServerURL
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

    /// Builds the v1 `/pair/supp` URL or prepares a v2 `/pair#...&v=2` URL for loading in WKWebView.
    public func pairingWebViewURL(from scannedURL: URL, config: FxAConfig = .firefoxIOS) throws -> (url: URL, isV2: Bool) {
        guard scannedURL.host?.lowercased() == config.contentServerURL.host?.lowercased() else {
            throw FxAClientError.invalidPairingURL("QR code does not point to \(config.contentServerURL.host ?? "accounts.firefox.com").")
        }
        let fragment = scannedURL.fragment ?? ""
        let fragmentPairs = fragment.split(separator: "&").map(String.init)
        let isV2 = fragmentPairs.contains("v=2")

        if isV2 {
            var components = URLComponents(url: scannedURL, resolvingAgainstBaseURL: false)
            var items = components?.queryItems ?? []
            items.removeAll { $0.name == "embed" }
            items.append(URLQueryItem(name: "embed", value: "customtab"))
            components?.queryItems = items
            guard let url = components?.url else {
                throw FxAClientError.invalidURL
            }
            return (url, true)
        }

        // Pairing v1: load /pair/supp with our OAuth query parameters and the QR's fragment.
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
        components?.percentEncodedFragment = fragment
        guard let url = components?.url else {
            throw FxAClientError.invalidURL
        }
        return (url, false)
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

public struct FxAAccountCredentials: Codable, Equatable, Sendable {
    public let refreshToken: String
    public let syncKey: ScopedKey
    public let email: String?
    public let displayName: String?

    public init(refreshToken: String, syncKey: ScopedKey, email: String? = nil, displayName: String? = nil) {
        self.refreshToken = refreshToken
        self.syncKey = syncKey
        self.email = email
        self.displayName = displayName
    }
}

public enum FxAClientError: Error, LocalizedError {
    case invalidURL
    case invalidPairingURL(String)
    case oauthStateMismatch
    case missingRefreshToken
    case missingScopedKeys
    case missingOldSyncKey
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
        case .httpError(let statusCode, let message):
            return "Server returned HTTP \(statusCode): \(message)"
        case .unauthorized:
            return "Your Mozilla session expired or was revoked. Please sign in again."
        case .invalidResponse:
            return "Unexpected response from Mozilla servers."
        }
    }
}

public actor FirefoxSyncClient {
    private let config: FxAConfig
    private let session: URLSession
    private var clockSkewSeconds: Int64 = 0

    public init(config: FxAConfig = .firefoxIOS, session: URLSession = .shared) {
        self.config = config
        self.session = session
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

        guard let refreshToken = tokenResponse.refreshToken else {
            throw FxAClientError.missingRefreshToken
        }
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

        let profile = try? await fetchProfile(refreshToken: refreshToken)
        return FxAAccountCredentials(
            refreshToken: refreshToken,
            syncKey: oldSyncKey,
            email: profile?.email,
            displayName: profile?.displayName
        )
    }

    public func fetchSyncedTabs(credentials: FxAAccountCredentials) async throws -> [SyncedDeviceTabs] {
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

        let cryptoKeysURL = try storageURL(apiEndpoint: tokenServerResponse.apiEndpoint, path: "storage/crypto/keys")
        let cryptoKeysData = try await hawkGET(url: cryptoKeysURL, token: tokenServerResponse)
        let cryptoKeysBSO = try JSONDecoder().decode(SyncBSO.self, from: cryptoKeysData)
        let cryptoKeys = try TabsBSODecoder.decryptCryptoKeys(bso: cryptoKeysBSO, rootKeyBundle: rootKeyBundle)
        let tabsKeyBundle = try cryptoKeys.keyBundle(for: "tabs")

        let tabsURL = try storageURL(
            apiEndpoint: tokenServerResponse.apiEndpoint,
            path: "storage/tabs",
            queryItems: [URLQueryItem(name: "full", value: "1")]
        )
        let tabsData = try await hawkGET(url: tabsURL, token: tokenServerResponse)
        let bsos = try JSONDecoder().decode([SyncBSO].self, from: tabsData)

        var devices: [SyncedDeviceTabs] = []
        for bso in bsos {
            if let device = try TabsBSODecoder.decryptDeviceTabs(bso: bso, tabsKeyBundle: tabsKeyBundle),
               !device.tabs.isEmpty {
                devices.append(device)
            }
        }

        return devices.sorted { lhs, rhs in
            let lDate = lhs.modifiedAt ?? .distantPast
            let rDate = rhs.modifiedAt ?? .distantPast
            if lDate != rDate {
                return lDate > rDate
            }
            return lhs.clientName.localizedCaseInsensitiveCompare(rhs.clientName) == .orderedAscending
        }
    }

    public func destroyRefreshToken(_ refreshToken: String) async {
        let url = config.oauthServerURL.appendingPathComponent("v1/destroy")
        let body: [String: Any] = ["refresh_token": refreshToken]
        _ = try? await postJSONRaw(url: url, body: body)
    }

    // MARK: - Private HTTP Helpers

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
        let (data, response) = try await session.data(for: request)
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
        _ = try? await postJSONRaw(url: url, body: ["token": token])
    }

    private func fetchTokenserverToken(accessToken: String, keyID: String) async throws -> TokenserverResponse {
        var request = URLRequest(url: config.tokenServerURL)
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue(keyID, forHTTPHeaderField: "X-KeyID")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")

        let (data, response) = try await session.data(for: request)
        if let http = response as? HTTPURLResponse,
           let tsHeader = http.value(forHTTPHeaderField: "X-Timestamp"),
           let serverTS = Double(tsHeader) {
            clockSkewSeconds = Int64(serverTS.rounded()) - Int64(Date().timeIntervalSince1970)
        }
        try validateHTTP(response: response, data: data)
        return try JSONDecoder().decode(TokenserverResponse.self, from: data)
    }

    private func hawkGET(url: URL, token: TokenserverResponse, allowRetry: Bool = true) async throws -> Data {
        let ts = Int64(Date().timeIntervalSince1970) + clockSkewSeconds
        let authHeader = try HawkAuth.authorizationHeader(
            method: "GET",
            url: url,
            id: token.id,
            key: token.key,
            timestamp: ts,
            nonce: HawkAuth.randomNonce()
        )
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue(authHeader, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw FxAClientError.invalidResponse
        }
        if http.statusCode == 401, allowRetry,
           let weaveTS = http.value(forHTTPHeaderField: "X-Weave-Timestamp"),
           let serverSeconds = Double(weaveTS) {
            clockSkewSeconds = Int64(serverSeconds.rounded()) - Int64(Date().timeIntervalSince1970)
            return try await hawkGET(url: url, token: token, allowRetry: false)
        }
        try validateHTTP(response: response, data: data)
        return data
    }

    private func storageURL(apiEndpoint: String, path: String, queryItems: [URLQueryItem] = []) throws -> URL {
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

    private func postJSON<T: Decodable>(url: URL, body: [String: Any]) async throws -> T {
        let data = try await postJSONRaw(url: url, body: body)
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func postJSONRaw(url: URL, body: [String: Any]) async throws -> Data {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Firefox-iOS-FxA/24", forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await session.data(for: request)
        try validateHTTP(response: response, data: data)
        return data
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
               let errno = errorJSON["errno"] as? Int,
               errno == 108 || errno == 110 {
                throw FxAClientError.unauthorized
            }
            let message = String(data: data, encoding: .utf8) ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            throw FxAClientError.httpError(statusCode: http.statusCode, message: message)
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
