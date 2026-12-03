import CryptoKit
import Foundation
import XCTest
@testable import FirefoxSyncCore

final class FirefoxSyncCoreTests: XCTestCase {
    // Official test vector from mozilla/application-services components/fxa-client/src/internal/scoped_keys.rs
    func testDecryptScopedKeysJWEVector() throws {
        let d = try XCTUnwrap(Base64URL.decode("UayD4kn_4QHvLvLLSSaANfDUp9AcQndQu_TohQKoyn8"))
        let privateKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: d)
        let jwk = ScopedKeysJWE.publicJWK(from: privateKey)

        XCTAssertEqual(jwk.kty, "EC")
        XCTAssertEqual(jwk.crv, "P-256")
        XCTAssertEqual(jwk.x, "ARvGIPJ5eIFdp6YTM-INVDqwfun2R9FfCUvXbH7QCIU")
        XCTAssertEqual(jwk.y, "hk8gP0Po8nBh-WSiTsvsyesC5c1L6fGOEVuX8FHsvTs")

        let jwe = "eyJhbGciOiJFQ0RILUVTIiwia2lkIjoiNFBKTTl5dGVGeUtsb21ILWd2UUtyWGZ0a0N3ak9HNHRfTmpYVXhLM1VqSSIsImVwayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IlB3eG9Na1RjSVZ2TFlKWU4wM2R0Y3o2TEJrR0FHaU1hZWlNQ3lTZXEzb2MiLCJ5IjoiLUYtTllRRDZwNUdSQ2ZoYm1hN3NvNkhxdExhVlNub012S0pFcjFBeWlaSSJ9LCJlbmMiOiJBMjU2R0NNIn0..b9FPhjjpmAmo_rP8.ur9jTry21Y2trvtcanSFmAtiRfF6s6qqyg6ruRal7PCwa7PxDzAuMN6DZW5BiK8UREOH08-FyRcIgdDOm5Zq8KwVAn56PGfcH30aNDGQNkA_mpfjx5Tj2z8kI6ryLWew4PGZb-PsL1g-_eyXhktq7dAhetjNYttKwSREWQFokv7N3nJGpukBqnwL1ost-MjDXlINZLVJKAiMHDcu-q7Epitwid2c2JVGOSCJjbZ4-zbxVmZ4o9xhFb2lbvdiaMygH6bPlrjEK99uT6XKtaIZmyDwftbD6G3x4On-CqA2TNL6ILRaJMtmyX--ctL0IrngUIHg_F0Wz94v.zBD8NACkUcZTPLH0tceGnA"

        let keys = try ScopedKeysJWE.decryptScopedKeys(compactJWE: jwe, privateKey: privateKey)
        let oldSync = try XCTUnwrap(keys[FxAScope.oldSync])
        XCTAssertEqual(oldSync.kty, "oct")
        XCTAssertEqual(oldSync.kid, "1526414944666-zgTjf5oXmPmBjxwXWFsDWg")
        XCTAssertEqual(
            oldSync.k,
            "8ek1VNk4sjrNP0DhGC4crzQtwmpoR64zHuFMHb4Tw-exR70Z2SSIfMSrJDTLEZid9lD05-hbA3n2Q4Esjlu1tA"
        )
        let bundle = try SyncKeyBundle(kSyncBase64URL: oldSync.k)
        XCTAssertEqual(bundle.encryptionKey.count, 32)
        XCTAssertEqual(bundle.hmacKey.count, 32)
    }

    // Official test vector from mozilla/application-services components/sync15/src/key_bundle.rs
    func testSyncKeyBundleDecryptVector() throws {
        let encKeyB64 = "9K/wLdXdw+nrTtXo4ZpECyHFNr4d7aYHqeg3KW9+m6Q="
        let hmacKeyB64 = "MMntEfutgLTc8FlTLQFms8/xMPmCldqPlq/QQXEjx70="
        let ivB64 = "GX8L37AAb2FZJMzIoXlX8w=="
        let hmacHex = "b1e6c18ac30deb70236bc0d65a46f7a4dce3b8b0e02cf92182b914e3afa5eebc"
        let ciphertextB64 = [
            "NMsdnRulLwQsVcwxKW9XwaUe7ouJk5Wn80QhbD80l0HEcZGCynh45qIbeYBik0lgcHbK",
            "mlIxTJNwU+OeqipN+/j7MqhjKOGIlvbpiPQQLC6/ffF2vbzL0nzMUuSyvaQzyGGkSYM2",
            "xUFt06aNivoQTvU2GgGmUK6MvadoY38hhW2LCMkoZcNfgCqJ26lO1O0sEO6zHsk3IVz6",
            "vsKiJ2Hq6VCo7hu123wNegmujHWQSGyf8JeudZjKzfi0OFRRvvm4QAKyBWf0MgrW1F8S",
            "FDnVfkq8amCB7NhdwhgLWbN+21NitNwWYknoEWe1m6hmGZDgDT32uxzWxCV8QqqrpH/Z",
            "ggViEr9uMgoy4lYaWqP7G5WKvvechc62aqnsNEYhH26A5QgzmlNyvB+KPFvPsYzxDnSC",
            "jOoRSLx7GG86wT59QZw=",
        ].joined()

        let expectedCleartextB64 = [
            "eyJpZCI6IjVxUnNnWFdSSlpYciIsImhpc3RVcmkiOiJmaWxlOi8vL1VzZXJzL2phc29u",
            "L0xpYnJhcnkvQXBwbGljYXRpb24lMjBTdXBwb3J0L0ZpcmVmb3gvUHJvZmlsZXMva3Nn",
            "ZDd3cGsuTG9jYWxTeW5jU2VydmVyL3dlYXZlL2xvZ3MvIiwidGl0bGUiOiJJbmRleCBv",
            "ZiBmaWxlOi8vL1VzZXJzL2phc29uL0xpYnJhcnkvQXBwbGljYXRpb24gU3VwcG9ydC9G",
            "aXJlZm94L1Byb2ZpbGVzL2tzZ2Q3d3BrLkxvY2FsU3luY1NlcnZlci93ZWF2ZS9sb2dz",
            "LyIsInZpc2l0cyI6W3siZGF0ZSI6MTMxOTE0OTAxMjM3MjQyNSwidHlwZSI6MX1dfQ==",
        ].joined()
        let expectedCleartext = try XCTUnwrap(String(data: XCTUnwrap(Data(base64Encoded: expectedCleartextB64)), encoding: .utf8))

        let bundle = try SyncKeyBundle(encryptionKeyBase64: encKeyB64, hmacKeyBase64: hmacKeyB64)
        let decrypted = try bundle.decrypt(
            ciphertextBase64: ciphertextB64,
            ivBase64: ivB64,
            hmacHex: hmacHex.uppercased()
        )
        XCTAssertEqual(String(decoding: decrypted, as: UTF8.self), expectedCleartext)

        // Tampered HMAC must fail before decryption.
        XCTAssertThrowsError(
            try bundle.decrypt(
                ciphertextBase64: ciphertextB64,
                ivBase64: ivB64,
                hmacHex: "00" + String(hmacHex.dropFirst(2))
            )
        ) { error in
            XCTAssertEqual(error as? SyncCryptoError, .hmacMismatch)
        }
    }

    // Official Hawk v1 header test vector from mozilla/hawk README
    func testHawkHeaderVector() throws {
        let url = try XCTUnwrap(URL(string: "http://example.com:8000/resource/1?b=1&a=2"))
        let header = try HawkAuth.authorizationHeader(
            method: "GET",
            url: url,
            id: "dh37fgj492je",
            key: "werxhqb98rpaxn39848xrunpaw3489ruxnpa98w4rxn",
            timestamp: 1353832234,
            nonce: "j4h3g2",
            ext: "some-app-ext-data"
        )
        XCTAssertEqual(
            header,
            "Hawk id=\"dh37fgj492je\", ts=\"1353832234\", nonce=\"j4h3g2\", ext=\"some-app-ext-data\", mac=\"6R4rV5iE+NPoym+WwjeHzjAGXUtLNIxmo1vpMofpLAE=\""
        )
    }

    func testOAuthURLAndPairingURLConstruction() throws {
        let flow = try FxAPendingOAuthFlow()
        let authURL = flow.authorizationURL()
        let components = try XCTUnwrap(URLComponents(url: authURL, resolvingAgainstBaseURL: false))
        let query = Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })

        XCTAssertEqual(query["client_id"], FxAConfig.clientID)
        XCTAssertEqual(query["context"], "oauth_webchannel_v1")
        XCTAssertEqual(query["service"], "sync")
        XCTAssertEqual(query["access_type"], "offline")
        XCTAssertEqual(query["code_challenge_method"], "S256")
        XCTAssertEqual(query["state"], flow.state)
        XCTAssertEqual(query["keys_jwk"], flow.keysJWKParameter)
        XCTAssertEqual(query["scope"], "\(FxAScope.profile) \(FxAScope.oldSync)")

        let v2QR = try XCTUnwrap(URL(string: "https://accounts.firefox.com/pair#channel_id=abc_123&channel_key=def-456&v=2"))
        let v2Result = try flow.pairingWebViewURL(from: v2QR)
        XCTAssertTrue(v2Result.isV2)
        XCTAssertEqual(
            v2Result.url.absoluteString,
            "https://accounts.firefox.com/pair?embed=customtab#channel_id=abc_123&channel_key=def-456&v=2"
        )

        // Query strings in a scanned v2 URL must never be forwarded into the rebuilt URL.
        let v2WithInjectedQuery = try XCTUnwrap(
            URL(string: "https://accounts.firefox.com/pair?redirect_to=https://evil.example#channel_id=abc&channel_key=def&v=2")
        )
        let v2Clean = try flow.pairingWebViewURL(from: v2WithInjectedQuery)
        XCTAssertEqual(
            v2Clean.url.absoluteString,
            "https://accounts.firefox.com/pair?embed=customtab#channel_id=abc&channel_key=def&v=2"
        )

        let v1QR = try XCTUnwrap(URL(string: "https://accounts.firefox.com/pair#channel_id=abc&channel_key=def"))
        let v1Result = try flow.pairingWebViewURL(from: v1QR)
        XCTAssertFalse(v1Result.isV2)
        XCTAssertEqual(v1Result.url.path, "/pair/supp")
        XCTAssertEqual(v1Result.url.fragment, "channel_id=abc&channel_key=def")
    }

    func testPairingQRValidationRejectsMaliciousURLs() throws {
        let badURLs = [
            "http://accounts.firefox.com/pair#channel_id=abc&channel_key=def&v=2",
            "https://accounts.firefox.com:8443/pair#channel_id=abc&channel_key=def&v=2",
            "https://user@accounts.firefox.com/pair#channel_id=abc&channel_key=def&v=2",
            "https://accounts.firefox.com/settings#channel_id=abc&channel_key=def&v=2",
            "https://evil.example/pair#channel_id=abc&channel_key=def&v=2",
            "https://accounts.firefox.com/pair#v=2",
            "https://accounts.firefox.com/pair#channel_id=abc&channel_key=def&v=3",
            "https://accounts.firefox.com/pair#channel_id=abc&channel_key=def&extra=1",
            "https://accounts.firefox.com/pair#channel_id=abc&channel_id=xyz&channel_key=def",
            "https://accounts.firefox.com/pair#channel_id=../bad&channel_key=def",
        ]
        for raw in badURLs {
            let url = try XCTUnwrap(URL(string: raw))
            XCTAssertThrowsError(try FxAPendingOAuthFlow.parsePairingQR(url), "Expected failure for \(raw)")
        }
    }

    func testJWERejectsCriticalHeadersAndWrongIVLength() throws {
        let privateKey = P256.KeyAgreement.PrivateKey()
        let epk = ScopedKeysJWE.publicJWK(from: P256.KeyAgreement.PrivateKey())

        let critHeader: [String: Any] = [
            "alg": "ECDH-ES",
            "enc": "A256GCM",
            "crit": ["exp"],
            "epk": ["kty": epk.kty, "crv": epk.crv, "x": epk.x, "y": epk.y],
        ]
        let critHeaderB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: critHeader))
        let critJWE = "\(critHeaderB64)..\(Base64URL.encode(Data(repeating: 1, count: 12))).\(Base64URL.encode(Data([1, 2]))).\(Base64URL.encode(Data(repeating: 2, count: 16)))"
        XCTAssertThrowsError(try ScopedKeysJWE.decryptScopedKeys(compactJWE: critJWE, privateKey: privateKey)) { error in
            XCTAssertEqual(error as? JWEError, .unsupportedCriticalHeaders)
        }

        let validHeader: [String: Any] = [
            "alg": "ECDH-ES",
            "enc": "A256GCM",
            "epk": ["kty": epk.kty, "crv": epk.crv, "x": epk.x, "y": epk.y],
        ]
        let validHeaderB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: validHeader))
        let shortIVJWE = "\(validHeaderB64)..\(Base64URL.encode(Data(repeating: 1, count: 8))).\(Base64URL.encode(Data([1, 2]))).\(Base64URL.encode(Data(repeating: 2, count: 16)))"
        XCTAssertThrowsError(try ScopedKeysJWE.decryptScopedKeys(compactJWE: shortIVJWE, privateKey: privateKey)) { error in
            XCTAssertEqual(error as? JWEError, .invalidIVLength)
        }
    }

    func testTabURLValidationAndCryptoKeysIDBinding() throws {
        XCTAssertNotNil(TabsBSODecoder.webURL(from: "https://example.com/path?a=1", schemes: ["http", "https"]))
        XCTAssertNotNil(TabsBSODecoder.webURL(from: "http://example.com", schemes: ["http", "https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "javascript:alert(1)", schemes: ["http", "https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "file:///etc/passwd", schemes: ["http", "https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "about:config", schemes: ["http", "https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "https:///no-host", schemes: ["http", "https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "https://trusted.com@evil.example/login", schemes: ["http", "https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "https://user:pass@example.com/", schemes: ["http", "https"]))

        XCTAssertNotNil(TabsBSODecoder.webURL(from: "https://example.com/favicon.ico", schemes: ["https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "http://example.com/favicon.ico", schemes: ["https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "page-icon:https://example.com/", schemes: ["https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "data:image/png;base64,AAAA", schemes: ["https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "https://user@example.com/favicon.ico", schemes: ["https"]))
        XCTAssertNil(TabsBSODecoder.webURL(from: "https:///favicon.ico", schemes: ["https"]))

        let keyBundle = try SyncKeyBundle(
            encryptionKey: Data(repeating: 0x11, count: 32),
            hmacKey: Data(repeating: 0x22, count: 32)
        )
        let wrongIDBSO = SyncBSO(id: "not-keys", modified: nil, payload: "{}")
        XCTAssertThrowsError(try TabsBSODecoder.decryptCryptoKeys(bso: wrongIDBSO, rootKeyBundle: keyBundle)) { error in
            XCTAssertEqual(error as? SyncCryptoError, .recordIDMismatch(expected: "keys", actual: "not-keys"))
        }
    }

    func testStorageEndpointTimestampAndHawkGuards() throws {
        XCTAssertNoThrow(
            try FirefoxSyncClient.validatedStorageURL(
                apiEndpoint: "https://sync-1-us-west1-g.sync.services.mozilla.com/1.5/12345",
                path: "storage/tabs"
            )
        )
        XCTAssertThrowsError(
            try FirefoxSyncClient.validatedStorageURL(
                apiEndpoint: "http://sync.example.com/1.5/12345",
                path: "storage/tabs"
            )
        ) { error in
            XCTAssertEqual(error as? FxAClientError, .insecureStorageEndpoint)
        }
        XCTAssertThrowsError(
            try FirefoxSyncClient.validatedStorageURL(
                apiEndpoint: "https://user@sync.example.com/1.5/12345",
                path: "storage/tabs"
            )
        ) { error in
            XCTAssertEqual(error as? FxAClientError, .insecureStorageEndpoint)
        }
        XCTAssertThrowsError(
            try FirefoxSyncClient.validatedStorageURL(
                apiEndpoint: "https://sync.example.com/1.5/12345?foo=bar",
                path: "storage/tabs"
            )
        ) { error in
            XCTAssertEqual(error as? FxAClientError, .insecureStorageEndpoint)
        }
        XCTAssertThrowsError(
            try FirefoxSyncClient.validatedStorageURL(
                apiEndpoint: "https://sync.example.com/1.5/12345#frag",
                path: "storage/tabs"
            )
        ) { error in
            XCTAssertEqual(error as? FxAClientError, .insecureStorageEndpoint)
        }
        XCTAssertTrue(FirefoxSyncClient.isSafeHeaderToken("1526414944666-zgTjf5oXmPmBjxwXWFsDWg"))
        XCTAssertFalse(FirefoxSyncClient.isSafeHeaderToken("bad\r\nX-Injected: 1"))
        XCTAssertFalse(FirefoxSyncClient.isSafeHeaderToken(""))

        XCTAssertNil(FirefoxSyncClient.safeClockSkew(serverTimestampHeader: "NaN"))
        XCTAssertNil(FirefoxSyncClient.safeClockSkew(serverTimestampHeader: "inf"))
        XCTAssertNil(FirefoxSyncClient.safeClockSkew(serverTimestampHeader: "-inf"))
        XCTAssertNil(FirefoxSyncClient.safeClockSkew(serverTimestampHeader: "0"))
        XCTAssertNil(FirefoxSyncClient.safeClockSkew(serverTimestampHeader: "999999999999"))
        let now = Date(timeIntervalSince1970: 1_750_000_000)
        XCTAssertEqual(
            FirefoxSyncClient.safeClockSkew(serverTimestampHeader: "1750000015.2", now: now),
            15
        )

        let url = try XCTUnwrap(URL(string: "https://sync.example.com/storage/tabs"))
        XCTAssertThrowsError(
            try HawkAuth.authorizationHeader(method: "GET", url: url, id: "abc", key: "k", timestamp: 0, nonce: "n")
        ) { error in
            XCTAssertEqual(error as? HawkError, .invalidTimestamp)
        }
        XCTAssertThrowsError(
            try HawkAuth.authorizationHeader(method: "GET", url: url, id: "ab\"c", key: "k", timestamp: 100, nonce: "n")
        ) { error in
            XCTAssertEqual(error as? HawkError, .invalidHeaderField)
        }
    }

    func testSecretRedactionBidiStrippingAndCiphertextAlignment() throws {
        let scoped = ScopedKey(scope: FxAScope.oldSync, k: "super-secret-ksync", kid: "123-abc")
        XCTAssertFalse(String(describing: scoped).contains("super-secret-ksync"))
        XCTAssertFalse(String(reflecting: scoped).contains("super-secret-ksync"))

        let creds = FxAAccountCredentials(refreshToken: "super-secret-refresh", syncKey: scoped, email: "user@example.com")
        XCTAssertFalse(String(describing: creds).contains("super-secret-refresh"))
        XCTAssertFalse(String(describing: creds).contains("super-secret-ksync"))
        XCTAssertFalse(String(reflecting: creds).contains("super-secret-refresh"))

        let spoofed = "Docs \u{202E}gpj.exe\u{202C} "
        XCTAssertEqual(TabsBSODecoder.sanitizeDisplayText(spoofed), "Docs gpj.exe")

        let keyBundle = try SyncKeyBundle(
            encryptionKey: Data(repeating: 0x11, count: 32),
            hmacKey: Data(repeating: 0x22, count: 32)
        )
        let badCipherB64 = Data([0x01, 0x02, 0x03]).base64EncodedString()
        let validMAC = HexEncoding.encodeLower(
            Data(HMAC<SHA256>.authenticationCode(for: Data(badCipherB64.utf8), using: SymmetricKey(data: keyBundle.hmacKey)))
        )
        let ivB64 = Data(repeating: 0x33, count: 16).base64EncodedString()
        XCTAssertThrowsError(
            try keyBundle.decrypt(ciphertextBase64: badCipherB64, ivBase64: ivB64, hmacHex: validMAC)
        ) { error in
            XCTAssertEqual(error as? SyncCryptoError, .invalidCiphertextLength)
        }
    }

    func testWebChannelMessageParsingObjectAndJSONString() {
        // String-serialized detail (default WKWebView UA without "fxios").
        let oauthLoginJSON = #"{"id":"account_updates","message":{"command":"fxaccounts:oauth_login","data":{"code":"0123456789abcdef","state":"state-xyz","action":"pairing","redirect":"urn:ietf:wg:oauth:2.0:oob:oauth-redirect-webchannel"},"messageId":"17957250000001"}}"#
        let parsedStringLogin = FxAWebChannelMessage.parse(scriptMessageBody: [
            "type": "WebChannelMessageToChrome",
            "detail": oauthLoginJSON,
        ])
        XCTAssertEqual(parsedStringLogin, .oauthLogin(code: "0123456789abcdef", state: "state-xyz"))

        let statusJSON = #"{"id":"account_updates","message":{"command":"fxaccounts:fxa_status","data":{"isPairing":true},"messageId":"17957250000002"}}"#
        XCTAssertEqual(
            FxAWebChannelMessage.parse(scriptMessageBody: ["detail": statusJSON]),
            .fxaStatus(messageID: 17_957_250_000_002)
        )

        // Object detail (FxiOS UA).
        let objectBody: [String: Any] = [
            "type": "WebChannelMessageToChrome",
            "detail": [
                "id": "account_updates",
                "message": [
                    "command": "fxaccounts:pair_oauth_start",
                    "messageId": 42,
                    "data": [:],
                ],
            ],
        ]
        XCTAssertEqual(FxAWebChannelMessage.parse(scriptMessageBody: objectBody), .pairOAuthStart(messageID: 42))

        // Reject wrong channel ID, missing fields, boolean messageId, malformed JSON, and oversized detail.
        let wrongChannelJSON = #"{"id":"other_channel","message":{"command":"fxaccounts:oauth_login","data":{"code":"abc","state":"def"}}}"#
        XCTAssertNil(FxAWebChannelMessage.parse(scriptMessageBody: ["detail": wrongChannelJSON]))

        let missingStateJSON = #"{"id":"account_updates","message":{"command":"fxaccounts:oauth_login","data":{"code":"abc","state":""}}}"#
        XCTAssertNil(FxAWebChannelMessage.parse(scriptMessageBody: ["detail": missingStateJSON]))

        let boolIDJSON = #"{"id":"account_updates","message":{"command":"fxaccounts:fxa_status","messageId":true}}"#
        XCTAssertNil(FxAWebChannelMessage.parse(scriptMessageBody: ["detail": boolIDJSON]))

        XCTAssertNil(FxAWebChannelMessage.parse(scriptMessageBody: ["detail": "{not-json"]))
        XCTAssertNil(FxAWebChannelMessage.parse(scriptMessageBody: ["detail": String(repeating: "a", count: 70_000)]))
    }

    func testActiveDeviceFilterMatchesFxAAndSyncClientsAndDeduplicates() throws {
        let sampleTab = SyncedTab(
            id: "t1",
            title: "Example",
            url: try XCTUnwrap(URL(string: "https://example.com")),
            lastUsed: Date(timeIntervalSince1970: 1_760_000_000)
        )
        let windows = [SyncedWindow(id: "default", tabs: [sampleTab])]

        let olderMac = SyncedDeviceTabs(
            id: "sync-mac-old",
            clientName: "Old Mac Name",
            modifiedAt: Date(timeIntervalSince1970: 1_700_000_000),
            windows: windows
        )
        let newerMac = SyncedDeviceTabs(
            id: "sync-mac-new",
            clientName: "Stale Tab Record Name",
            modifiedAt: Date(timeIntervalSince1970: 1_760_000_000),
            windows: windows
        )
        let directMatchDevice = SyncedDeviceTabs(
            id: "fxa-direct-2",
            clientName: "Firefox on Linux",
            modifiedAt: Date(timeIntervalSince1970: 1_750_000_000),
            windows: windows
        )
        let orphanedOldPhone = SyncedDeviceTabs(
            id: "orphan-2019",
            clientName: "iPhone X (2019)",
            modifiedAt: Date(timeIntervalSince1970: 1_550_000_000),
            windows: windows
        )
        let disconnectedClient = SyncedDeviceTabs(
            id: "sync-disconnected",
            clientName: "Old Work Laptop",
            modifiedAt: Date(timeIntervalSince1970: 1_650_000_000),
            windows: windows
        )
        let selfDevice = SyncedDeviceTabs(
            id: "fxa-current",
            clientName: "This iPhone",
            modifiedAt: Date(timeIntervalSince1970: 1_760_000_500),
            windows: windows
        )

        let fxaDevices = [
            FxADeviceRecord(
                id: "fxa-mac-1",
                name: "MacBook Pro \u{202E}",
                isCurrentDevice: false,
                availableCommands: [CloseTabsCommand.name: "{}"]
            ),
            FxADeviceRecord(id: "fxa-direct-2", name: "", isCurrentDevice: false, availableCommands: nil),
            FxADeviceRecord(id: "fxa-current", name: "This iPhone", isCurrentDevice: true, availableCommands: nil),
        ]
        let syncClients = [
            SyncClientRecord(id: "sync-mac-old", fxaDeviceId: "fxa-mac-1"),
            SyncClientRecord(id: "sync-mac-new", fxaDeviceId: "fxa-mac-1"),
            SyncClientRecord(id: "sync-disconnected", fxaDeviceId: "fxa-removed-device"),
        ]

        let filtered = ActiveDeviceFilter.filter(
            devices: [olderMac, newerMac, directMatchDevice, orphanedOldPhone, disconnectedClient, selfDevice],
            fxaDevices: fxaDevices,
            syncClients: syncClients
        )

        XCTAssertEqual(filtered.map(\.id), ["sync-mac-new", "fxa-direct-2"])
        XCTAssertEqual(filtered[0].clientName, "MacBook Pro")
        XCTAssertEqual(filtered[1].clientName, "Firefox on Linux")
        // Close commands target the FxA device, not the Sync record ID.
        XCTAssertEqual(filtered[0].closeTabsDeviceID, "fxa-mac-1")
        XCTAssertNil(filtered[1].closeTabsDeviceID)
    }

    // Example from RFC 8291 section 5.
    func testWebPushEncryptionVector() throws {
        let receiverKey = try P256.KeyAgreement.PublicKey(x963Representation: XCTUnwrap(Base64URL.decode(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
        )))
        let senderKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: XCTUnwrap(Base64URL.decode(
            "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
        )))
        let encrypted = try WebPushEncryption.encrypt(
            Data("When I grow up, I want to be a watermelon".utf8),
            receiverKey: receiverKey,
            authSecret: XCTUnwrap(Base64URL.decode("BTBZMqHH6r4Tts7J_aSIgg")),
            ephemeralKey: senderKey,
            salt: XCTUnwrap(Base64URL.decode("DGv6ra1nlYgDCS1FRnbzlw"))
        )
        XCTAssertEqual(
            Base64URL.encode(encrypted),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
                + "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT"
                + "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        )
    }

    func testCloseTabsPayloadUnwrapsDeviceKeysWithKSync() throws {
        let kSync = Data((0..<64).map { UInt8($0) })
        let fingerprint = Data([0xce, 0x04, 0xe3, 0x7f])
        let syncKey = ScopedKey(
            scope: FxAScope.oldSync,
            k: Base64URL.encode(kSync),
            kid: "1526414944666-\(Base64URL.encode(fingerprint))"
        )
        let receiverKey = P256.KeyAgreement.PrivateKey().publicKey
        let authSecret = Data(repeating: 7, count: 16)
        let wrapped = try SyncKeyBundle(kSyncData: kSync).encrypt(JSONSerialization.data(withJSONObject: [
            "publicKey": Base64URL.encode(receiverKey.x963Representation),
            "authSecret": Base64URL.encode(authSecret),
        ]))
        func commandKeys(kid: String) throws -> String {
            let json = try JSONSerialization.data(withJSONObject: [
                "kid": kid, "IV": wrapped.iv, "hmac": wrapped.hmac, "ciphertext": wrapped.ciphertext,
            ])
            return String(decoding: json, as: UTF8.self)
        }

        let ephemeralKey = P256.KeyAgreement.PrivateKey()
        let salt = Data(repeating: 9, count: 16)
        let url = try XCTUnwrap(URL(string: "https://example.com/a?b=c#d"))
        let payload = try CloseTabsCommand.encryptedPayload(
            urls: [url],
            commandKeys: commandKeys(kid: "ce04e37f"),
            syncKey: syncKey,
            ephemeralKey: ephemeralKey,
            salt: salt
        )
        let expected = try WebPushEncryption.encrypt(
            Data(#"{"urls":["https:\/\/example.com\/a?b=c#d"]}"#.utf8),
            receiverKey: receiverKey,
            authSecret: authSecret,
            ephemeralKey: ephemeralKey,
            salt: salt
        )
        XCTAssertEqual(payload, ["encrypted": Base64URL.encode(expected)])

        XCTAssertThrowsError(
            try CloseTabsCommand.encryptedPayload(urls: [url], commandKeys: commandKeys(kid: "ce04e37e"), syncKey: syncKey)
        ) { error in
            XCTAssertEqual(error as? CloseTabsCommandError, .mismatchedKeys)
        }
    }

    func testSyncKeyBundleEncryptRoundTripAndClientRecordEncryption() throws {
        let keyBundle = try SyncKeyBundle(
            encryptionKey: Data(repeating: 0x42, count: 32),
            hmacKey: Data(repeating: 0x24, count: 32)
        )
        let fixedIV = Data(0..<16)
        let clientJSON = #"{"id":"AbCdEf0123_-","name":"FF Tabs (iPhone)","type":"mobile","commands":[],"version":"1.0","protocols":["1.5"],"os":"iOS","appPackage":"net.frangio.FirefoxSyncTabs","application":"FF Tabs","formfactor":"phone","fxaDeviceId":"deadbeef01234567"}"#
        let encrypted = try keyBundle.encrypt(Data(clientJSON.utf8), iv: fixedIV)
        let payloadJSON = String(data: try JSONEncoder().encode(encrypted), encoding: .utf8)!
        let bso = SyncBSO(id: "AbCdEf0123_-", modified: 1_760_000_000, payload: payloadJSON)

        let decoded = try TabsBSODecoder.decryptClientRecord(bso: bso, clientsKeyBundle: keyBundle)
        XCTAssertEqual(decoded?.id, "AbCdEf0123_-")
        XCTAssertEqual(decoded?.fxaDeviceId, "deadbeef01234567")

        // The record this app uploads has the same fields. Outside an app, the test bundle
        // supplies `appPackage` and `version`.
        var localDevice = LocalDeviceInfo(application: "FF Tabs", isTablet: false)
        localDevice.id = "AbCdEf0123_-"
        localDevice.fxaDeviceId = "deadbeef01234567"
        let expectedRecord = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(clientJSON.utf8)) as? NSDictionary)
            .mutableCopy() as! NSMutableDictionary
        let uploadedRecord = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(localDevice)) as? NSDictionary
        ).mutableCopy() as! NSMutableDictionary
        XCTAssertNotNil(uploadedRecord["appPackage"] as? String)
        XCTAssertNotNil(uploadedRecord["version"] as? String)
        for record in [expectedRecord, uploadedRecord] {
            record.removeObjects(forKeys: ["appPackage", "version"])
        }
        XCTAssertEqual(uploadedRecord, expectedRecord)
        XCTAssertEqual(LocalDeviceInfo(application: "FF Tabs", isTablet: true).name, "FF Tabs (iPad)")

        // Tampering with ciphertext must fail HMAC before decryption.
        XCTAssertThrowsError(
            try keyBundle.decrypt(ciphertextBase64: "A" + String(encrypted.ciphertext.dropFirst()), ivBase64: encrypted.iv, hmacHex: encrypted.hmac)
        ) { error in
            XCTAssertEqual(error as? SyncCryptoError, .hmacMismatch)
        }

        // Backward-compatible decoding of Keychain credentials saved before device registration fields existed.
        let legacyCredsJSON = #"{"refreshToken":"tok","syncKey":{"kty":"oct","scope":"https://identity.mozilla.com/apps/oldsync","k":"abc","kid":"1-x"},"email":"a@b.com"}"#
        let legacyCreds = try JSONDecoder().decode(FxAAccountCredentials.self, from: Data(legacyCredsJSON.utf8))
        XCTAssertNil(legacyCreds.fxaDeviceID)
        XCTAssertNil(legacyCreds.syncClientID)
        XCTAssertNil(legacyCreds.lastClientUploadAt)

        // Sync record ID validation.
        let generatedID = FirefoxSyncClient.randomSyncClientID()
        XCTAssertEqual(generatedID.count, 12)
        XCTAssertTrue(FirefoxSyncClient.isValidSyncRecordID(generatedID))
        XCTAssertFalse(FirefoxSyncClient.isValidSyncRecordID("../tabs"))
        XCTAssertFalse(FirefoxSyncClient.isValidSyncRecordID("a/b"))
        XCTAssertFalse(FirefoxSyncClient.isValidSyncRecordID(""))
    }

    func testDecryptDeviceTabsOrganizesByWindowAndTabBarOrder() throws {
        let keyBundle = try SyncKeyBundle(
            encryptionKey: Data(repeating: 0x55, count: 32),
            hmacKey: Data(repeating: 0x66, count: 32)
        )

        // Mirrors Firefox Desktop's wire format:
        // - `tabs` array is sorted by `lastUsed` descending (not tab bar order)
        // - tab at position 0 omits `"index"` due to serde skip_if_default
        // - `windows` map gives window recency order via 1-based `index`
        let tabsJSON = """
        {
          "id": "desktop-1",
          "clientName": "MacBook Pro",
          "windows": {
            "window-1": { "id": "window-1", "index": 2, "lastUsed": 0 },
            "window-0": { "id": "window-0", "index": 1, "lastUsed": 0 }
          },
          "tabs": [
            { "title": "Win2 Second", "urlHistory": ["https://win2-second.example/"], "lastUsed": 500, "windowId": "window-1", "index": 1 },
            { "title": "Win1 Third", "urlHistory": ["https://win1-third.example/"], "lastUsed": 400, "windowId": "window-0", "index": 2 },
            { "title": "Win1 Second", "urlHistory": ["https://win1-second.example/"], "lastUsed": 300, "windowId": "window-0", "index": 1 },
            { "title": "Win2 First", "urlHistory": ["https://win2-first.example/"], "lastUsed": 200, "windowId": "window-1" },
            { "title": "Win1 First", "urlHistory": ["https://win1-first.example/"], "lastUsed": 100, "windowId": "window-0", "pinned": true }
          ]
        }
        """

        let encrypted = try keyBundle.encrypt(Data(tabsJSON.utf8), iv: Data(0..<16))
        let payloadJSON = String(data: try JSONEncoder().encode(encrypted), encoding: .utf8)!
        let bso = SyncBSO(id: "desktop-1", modified: 1_760_000_000, payload: payloadJSON)

        let device = try XCTUnwrap(TabsBSODecoder.decryptDeviceTabs(bso: bso, tabsKeyBundle: keyBundle))
        XCTAssertEqual(device.windows.map(\.id), ["window-0", "window-1"])
        XCTAssertEqual(
            device.windows[0].tabs.map(\.title),
            ["Win1 First", "Win1 Second", "Win1 Third"]
        )
        XCTAssertEqual(
            device.windows[1].tabs.map(\.title),
            ["Win2 First", "Win2 Second"]
        )

        // Legacy payload without windowId or index falls back to one window ordered by lastUsed desc,
        // and may carry `lastUsed` as a string.
        let legacyJSON = """
        {
          "id": "legacy-1",
          "clientName": "Old Firefox",
          "tabs": [
            { "title": "Older", "urlHistory": ["https://older.example/"], "lastUsed": 100 },
            { "title": "Newer", "urlHistory": ["https://newer.example/"], "lastUsed": "200" }
          ]
        }
        """
        let legacyEncrypted = try keyBundle.encrypt(Data(legacyJSON.utf8), iv: Data(0..<16))
        let legacyPayload = String(data: try JSONEncoder().encode(legacyEncrypted), encoding: .utf8)!
        let legacyBSO = SyncBSO(id: "legacy-1", modified: 1_760_000_000, payload: legacyPayload)

        let legacyDevice = try XCTUnwrap(TabsBSODecoder.decryptDeviceTabs(bso: legacyBSO, tabsKeyBundle: keyBundle))
        XCTAssertEqual(legacyDevice.windows.count, 1)
        XCTAssertEqual(legacyDevice.windows[0].tabs.map(\.title), ["Newer", "Older"])

        // Tab IDs stay stable when `lastUsed` reorders the incoming wire array, and
        // duplicate URLs in the same window still get distinct IDs.
        let tabsJSONReordered = """
        {
          "id": "desktop-1",
          "clientName": "MacBook Pro",
          "windows": {
            "window-0": { "id": "window-0", "index": 1, "lastUsed": 0 },
            "window-1": { "id": "window-1", "index": 2, "lastUsed": 0 }
          },
          "tabs": [
            { "title": "Win1 First", "urlHistory": ["https://win1-first.example/"], "lastUsed": 900, "windowId": "window-0", "pinned": true },
            { "title": "Win1 Second", "urlHistory": ["https://win1-second.example/"], "lastUsed": 800, "windowId": "window-0", "index": 1 },
            { "title": "Win1 Third", "urlHistory": ["https://win1-third.example/"], "lastUsed": 700, "windowId": "window-0", "index": 2 },
            { "title": "Win1 Dup", "urlHistory": ["https://win1-second.example/"], "lastUsed": 650, "windowId": "window-0", "index": 3 },
            { "title": "Win2 First", "urlHistory": ["https://win2-first.example/"], "lastUsed": 600, "windowId": "window-1" },
            { "title": "Win2 Second", "urlHistory": ["https://win2-second.example/"], "lastUsed": 550, "windowId": "window-1", "index": 1 }
          ]
        }
        """
        let reorderedEncrypted = try keyBundle.encrypt(Data(tabsJSONReordered.utf8), iv: Data(0..<16))
        let reorderedPayload = String(data: try JSONEncoder().encode(reorderedEncrypted), encoding: .utf8)!
        let reorderedBSO = SyncBSO(id: "desktop-1", modified: 1_760_000_010, payload: reorderedPayload)
        let reorderedDevice = try XCTUnwrap(TabsBSODecoder.decryptDeviceTabs(bso: reorderedBSO, tabsKeyBundle: keyBundle))

        XCTAssertEqual(
            Array(reorderedDevice.windows[0].tabs.prefix(3).map(\.id)),
            device.windows[0].tabs.map(\.id)
        )
        XCTAssertEqual(
            reorderedDevice.windows[1].tabs.map(\.id),
            device.windows[1].tabs.map(\.id)
        )
        XCTAssertNotEqual(reorderedDevice.windows[0].tabs[1].id, reorderedDevice.windows[0].tabs[3].id)
    }
}
