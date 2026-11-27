import CryptoKit
import Foundation

public enum JWEError: Error, LocalizedError, Equatable {
    case invalidCompactJWE
    case invalidHeader
    case unsupportedCriticalHeaders
    case unsupportedAlgorithm(String)
    case unsupportedEncryption(String)
    case unexpectedEncryptedKey
    case missingEphemeralKey
    case unsupportedCurve(String)
    case invalidCoordinateLength
    case invalidBase64
    case invalidIVLength
    case invalidAuthTag
    case decryptionFailed
    case invalidUTF8
    case invalidScopedKey

    public var errorDescription: String? {
        switch self {
        case .invalidCompactJWE: return "Invalid compact JWE format."
        case .invalidHeader: return "Invalid JWE protected header."
        case .unsupportedCriticalHeaders: return "Unsupported critical JWE headers."
        case .unsupportedAlgorithm(let alg): return "Unsupported JWE algorithm: \(alg)."
        case .unsupportedEncryption(let enc): return "Unsupported JWE encryption: \(enc)."
        case .unexpectedEncryptedKey: return "ECDH-ES JWE must have an empty encrypted key."
        case .missingEphemeralKey: return "Missing ephemeral public key in JWE header."
        case .unsupportedCurve(let crv): return "Unsupported elliptic curve: \(crv)."
        case .invalidCoordinateLength: return "Invalid P-256 coordinate length."
        case .invalidBase64: return "Invalid base64url segment in JWE."
        case .invalidIVLength: return "Invalid AES-GCM IV length."
        case .invalidAuthTag: return "Invalid AES-GCM authentication tag length."
        case .decryptionFailed: return "Failed to decrypt scoped keys JWE."
        case .invalidUTF8: return "Decrypted JWE payload is not valid UTF-8."
        case .invalidScopedKey: return "Invalid Sync scoped key payload."
        }
    }
}

public struct ECPublicJWK: Codable, Equatable, Sendable {
    public let kty: String
    public let crv: String
    public let x: String
    public let y: String

    public init(crv: String = "P-256", x: String, y: String) {
        self.kty = "EC"
        self.crv = crv
        self.x = x
        self.y = y
    }
}

public struct ScopedKey: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let kty: String
    public let scope: String
    public let k: String
    public let kid: String

    public init(kty: String = "oct", scope: String, k: String, kid: String) {
        self.kty = kty
        self.scope = scope
        self.k = k
        self.kid = kid
    }

    public var description: String {
        "ScopedKey(kty: \(kty), scope: \(scope), kid: \(kid), k: <redacted>)"
    }

    public var debugDescription: String { description }

    public func keyBytes() throws -> Data {
        guard let data = Base64URL.decode(k) else {
            throw JWEError.invalidBase64
        }
        return data
    }
}

public struct ScopedKeysJWE: Sendable {
    private struct ProtectedHeader: Decodable {
        let alg: String
        let enc: String
        let kid: String?
        let epk: ECPublicJWK?
        let apu: String?
        let apv: String?
        let crit: [String]?
    }

    public static func publicJWK(from privateKey: P256.KeyAgreement.PrivateKey) throws -> ECPublicJWK {
        let raw = privateKey.publicKey.rawRepresentation
        guard raw.count == 64 else {
            throw JWEError.invalidCoordinateLength
        }
        let x = Base64URL.encode(raw.prefix(32))
        let y = Base64URL.encode(raw.suffix(32))
        return ECPublicJWK(crv: "P-256", x: x, y: y)
    }

    public static func encodedKeysJWKParameter(from privateKey: P256.KeyAgreement.PrivateKey) throws -> String {
        let jwk = try publicJWK(from: privateKey)
        let data = try JSONEncoder().encode(jwk)
        return Base64URL.encode(data)
    }

    public static func decrypt(compactJWE: String, privateKey: P256.KeyAgreement.PrivateKey) throws -> String {
        let parts = compactJWE.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 5 else {
            throw JWEError.invalidCompactJWE
        }

        let headerRaw = parts[0]
        guard let headerData = Base64URL.decode(headerRaw),
              let header = try? JSONDecoder().decode(ProtectedHeader.self, from: headerData) else {
            throw JWEError.invalidHeader
        }
        if let crit = header.crit, !crit.isEmpty {
            throw JWEError.unsupportedCriticalHeaders
        }
        guard header.alg == "ECDH-ES" else {
            throw JWEError.unsupportedAlgorithm(header.alg)
        }
        guard header.enc == "A256GCM" else {
            throw JWEError.unsupportedEncryption(header.enc)
        }
        guard parts[1].isEmpty else {
            throw JWEError.unexpectedEncryptedKey
        }
        guard let epk = header.epk else {
            throw JWEError.missingEphemeralKey
        }
        guard epk.kty == "EC", epk.crv == "P-256" else {
            throw JWEError.unsupportedCurve(epk.crv)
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

        guard let utf8 = String(data: plaintext, encoding: .utf8) else {
            throw JWEError.invalidUTF8
        }
        return utf8
    }

    public static func decryptScopedKeys(
        compactJWE: String,
        privateKey: P256.KeyAgreement.PrivateKey
    ) throws -> [String: ScopedKey] {
        let json = try decrypt(compactJWE: compactJWE, privateKey: privateKey)
        return try JSONDecoder().decode([String: ScopedKey].self, from: Data(json.utf8))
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
