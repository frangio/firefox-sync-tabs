import CryptoKit
import Foundation
import XCTest
@testable import FirefoxSyncCore

final class FirefoxSyncCoreTests: XCTestCase {
    // Official test vector from mozilla/application-services components/fxa-client/src/internal/scoped_keys.rs
    func testDecryptScopedKeysJWEVector() throws {
        let d = try XCTUnwrap(Base64URL.decode("UayD4kn_4QHvLvLLSSaANfDUp9AcQndQu_TohQKoyn8"))
        let privateKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: d)
        let jwk = try ScopedKeysJWE.publicJWK(from: privateKey)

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
        let decrypted = try bundle.decryptString(
            ciphertextBase64: ciphertextB64,
            ivBase64: ivB64,
            hmacHex: hmacHex.uppercased()
        )
        XCTAssertEqual(decrypted, expectedCleartext)

        // Tampered HMAC must fail before decryption.
        XCTAssertThrowsError(
            try bundle.decryptString(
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
        let authURL = try flow.authorizationURL()
        let components = try XCTUnwrap(URLComponents(url: authURL, resolvingAgainstBaseURL: false))
        let query = Dictionary(uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") })

        XCTAssertEqual(query["client_id"], FxAConfig.firefoxIOS.clientID)
        XCTAssertEqual(query["context"], "oauth_webchannel_v1")
        XCTAssertEqual(query["service"], "sync")
        XCTAssertEqual(query["access_type"], "offline")
        XCTAssertEqual(query["code_challenge_method"], "S256")
        XCTAssertEqual(query["state"], flow.state)
        XCTAssertEqual(query["keys_jwk"], flow.keysJWKParameter)
        XCTAssertEqual(query["scope"], "\(FxAScope.profile) \(FxAScope.oldSync)")

        let v2QR = try XCTUnwrap(URL(string: "https://accounts.firefox.com/pair#channel_id=abc&channel_key=def&v=2"))
        let v2Result = try flow.pairingWebViewURL(from: v2QR)
        XCTAssertTrue(v2Result.isV2)
        XCTAssertTrue(v2Result.url.absoluteString.contains("embed=customtab"))
        XCTAssertEqual(v2Result.url.fragment, "channel_id=abc&channel_key=def&v=2")

        let v1QR = try XCTUnwrap(URL(string: "https://accounts.firefox.com/pair#channel_id=abc&channel_key=def"))
        let v1Result = try flow.pairingWebViewURL(from: v1QR)
        XCTAssertFalse(v1Result.isV2)
        XCTAssertEqual(v1Result.url.path, "/pair/supp")
        XCTAssertEqual(v1Result.url.fragment, "channel_id=abc&channel_key=def")
    }
}
