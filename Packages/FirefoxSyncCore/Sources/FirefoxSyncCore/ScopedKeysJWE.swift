import CryptoKit
import Foundation

enum JWEError: String, LocalizedError {
    case invalidCompactJWE = "Invalid compact JWE format."
    case invalidHeader = "Invalid JWE protected header."
    case unsupportedCriticalHeaders = "Unsupported critical JWE headers."
    case unsupportedAlgorithm = "Unsupported JWE algorithm."
    case unsupportedEncryption = "Unsupported JWE encryption."
    case unexpectedEncryptedKey = "ECDH-ES JWE must have an empty encrypted key."
    case missingEphemeralKey = "Missing ephemeral public key in JWE header."
    case unsupportedCurve = "Unsupported elliptic curve."
    case invalidCoordinateLength = "Invalid P-256 coordinate length."
    case invalidBase64 = "Invalid base64url segment in JWE."
    case invalidIVLength = "Invalid AES-GCM IV length."
    case invalidAuthTag = "Invalid AES-GCM authentication tag length."
    case decryptionFailed = "Failed to decrypt scoped keys JWE."
    case invalidScopedKey = "Invalid Sync scoped key payload."
}

struct ECPublicJWK: Codable, Equatable, Sendable {
    var kty = "EC"
    var crv = "P-256"
    let x: String
    let y: String
}

struct ScopedKey: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    var kty = "oct"
    let scope: String
    let k: String
    let kid: String

    var description: String {
        "ScopedKey(kty: \(kty), scope: \(scope), kid: \(kid), k: <redacted>)"
    }

    var debugDescription: String { description }
}

struct ScopedKeysJWE: Sendable {
    private struct ProtectedHeader: Decodable {
        let alg: String
        let enc: String
        let epk: ECPublicJWK?
        let apu: String?
        let apv: String?
        let crit: [String]?
    }

    static func publicJWK(from privateKey: P256.KeyAgreement.PrivateKey) -> ECPublicJWK {
        let raw = privateKey.publicKey.rawRepresentation // 32-byte x, then 32-byte y
        return ECPublicJWK(x: Base64URL.encode(raw.prefix(32)), y: Base64URL.encode(raw.suffix(32)))
    }

    static func encodedKeysJWKParameter(from privateKey: P256.KeyAgreement.PrivateKey) throws -> String {
        Base64URL.encode(try JSONEncoder().encode(publicJWK(from: privateKey)))
    }

    /// Decrypts the `keys_jwe` from the OAuth token response into its scoped keys, by scope.
    static func decryptScopedKeys(
        compactJWE: String,
        privateKey: P256.KeyAgreement.PrivateKey
    ) throws -> [String: ScopedKey] {
        let parts = compactJWE.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 5 else {
            throw JWEError.invalidCompactJWE
        }

        let headerRaw = parts[0]
        guard let headerData = Base64URL.decode(headerRaw),
              let header = try? headerData.decodedJSON(ProtectedHeader.self) else {
            throw JWEError.invalidHeader
        }
        if let crit = header.crit, !crit.isEmpty {
            throw JWEError.unsupportedCriticalHeaders
        }
        guard header.alg == "ECDH-ES" else {
            throw JWEError.unsupportedAlgorithm
        }
        guard header.enc == "A256GCM" else {
            throw JWEError.unsupportedEncryption
        }
        guard parts[1].isEmpty else {
            throw JWEError.unexpectedEncryptedKey
        }
        guard let epk = header.epk else {
            throw JWEError.missingEphemeralKey
        }
        guard epk.kty == "EC", epk.crv == "P-256" else {
            throw JWEError.unsupportedCurve
        }

        guard let xData = Base64URL.decode(epk.x),
              let yData = Base64URL.decode(epk.y),
              xData.count == 32,
              yData.count == 32 else {
            throw JWEError.invalidCoordinateLength
        }

        let peerRawKey = xData + yData
        let peerPublicKey = try P256.KeyAgreement.PublicKey(rawRepresentation: peerRawKey)
        let sharedSecret = try privateKey.sharedSecretFromKeyAgreement(with: peerPublicKey)

        let cek = deriveConcatKDFKey(
            sharedSecret: sharedSecret,
            algorithmID: header.enc,
            apu: header.apu ?? "",
            apv: header.apv ?? ""
        )

        guard let ivData = Base64URL.decode(parts[2]),
              let ciphertextData = Base64URL.decode(parts[3]),
              let tagData = Base64URL.decode(parts[4]) else {
            throw JWEError.invalidBase64
        }
        guard ivData.count == 12 else {
            throw JWEError.invalidIVLength
        }
        guard tagData.count == 16 else {
            throw JWEError.invalidAuthTag
        }

        let nonce = try AES.GCM.Nonce(data: ivData)
        let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertextData, tag: tagData)
        let aad = Data(headerRaw.utf8)

        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(sealedBox, using: cek, authenticating: aad)
        } catch {
            throw JWEError.decryptionFailed
        }
        return try plaintext.decodedJSON()
    }

    private static func deriveConcatKDFKey(
        sharedSecret: SharedSecret,
        algorithmID: String,
        apu: String,
        apv: String
    ) -> SymmetricKey {
        // Concat KDF with SHA-256 (1 round for 256-bit key).
        // Deliberately hashes `apu`/`apv` as UTF-8 strings (empty for FxA scoped keys) to match
        // mozilla/application-services `components/support/jwcrypto/src/ec.rs`.
        let digest = sharedSecret.withUnsafeBytes { zBytes -> SHA256.Digest in
            var hasher = SHA256()
            hasher.update(data: bigEndianUInt32(1))
            hasher.update(bufferPointer: zBytes)
            updateLengthPrefixed(&hasher, string: algorithmID)
            updateLengthPrefixed(&hasher, string: apu)
            updateLengthPrefixed(&hasher, string: apv)
            hasher.update(data: bigEndianUInt32(256))
            return hasher.finalize()
        }
        return SymmetricKey(data: Data(digest))
    }

    private static func updateLengthPrefixed(_ hasher: inout SHA256, string: String) {
        let bytes = Data(string.utf8)
        hasher.update(data: bigEndianUInt32(UInt32(bytes.count)))
        hasher.update(data: bytes)
    }

    private static func bigEndianUInt32(_ value: UInt32) -> Data {
        var big = value.bigEndian
        return Data(bytes: &big, count: 4)
    }
}
