import CommonCrypto
import CryptoKit
import Foundation

public enum SyncCryptoError: Error, LocalizedError, Equatable {
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidBase64
    case invalidHMACFormat
    case hmacMismatch
    case invalidIVLength
    case invalidCiphertextLength
    case encryptionFailed(Int32)
    case decryptionFailed(Int32)
    case invalidUTF8
    case recordIDMismatch(expected: String, actual: String)
    case missingCollectionKeys

    public var errorDescription: String? {
        switch self {
        case .invalidKeyLength(let expected, let actual):
            return "Invalid Sync key length (expected \(expected) bytes, got \(actual))."
        case .invalidBase64:
            return "Invalid base64 encoding in Sync payload."
        case .invalidHMACFormat:
            return "Invalid hex HMAC in Sync payload."
        case .hmacMismatch:
            return "Sync payload HMAC verification failed."
        case .invalidIVLength:
            return "Invalid AES-CBC IV length."
        case .invalidCiphertextLength:
            return "Invalid AES-CBC ciphertext length."
        case .encryptionFailed:
            return "Failed to encrypt Sync payload."
        case .decryptionFailed:
            return "Failed to decrypt Sync payload."
        case .invalidUTF8:
            return "Decrypted Sync payload is not valid UTF-8."
        case .recordIDMismatch(let expected, let actual):
            return "Sync record ID mismatch (envelope \(expected) vs payload \(actual))."
        case .missingCollectionKeys:
            return "Sync crypto/keys payload did not contain default collection keys."
        }
    }
}

public struct SyncKeyBundle: Equatable, Sendable {
    public let encryptionKey: Data
    public let hmacKey: Data

    public init(encryptionKey: Data, hmacKey: Data) throws {
        guard encryptionKey.count == 32 else {
            throw SyncCryptoError.invalidKeyLength(expected: 32, actual: encryptionKey.count)
        }
        guard hmacKey.count == 32 else {
            throw SyncCryptoError.invalidKeyLength(expected: 32, actual: hmacKey.count)
        }
        self.encryptionKey = encryptionKey
        self.hmacKey = hmacKey
    }

    public init(kSyncData: Data) throws {
        guard kSyncData.count == 64 else {
            throw SyncCryptoError.invalidKeyLength(expected: 64, actual: kSyncData.count)
        }
        try self.init(
            encryptionKey: Data(kSyncData.prefix(32)),
            hmacKey: Data(kSyncData.suffix(32))
        )
    }

    public init(kSyncBase64URL: String) throws {
        guard let data = Base64URL.decode(kSyncBase64URL) else {
            throw SyncCryptoError.invalidBase64
        }
        try self.init(kSyncData: data)
    }

    public init(encryptionKeyBase64: String, hmacKeyBase64: String) throws {
        guard let enc = Data(base64Encoded: encryptionKeyBase64),
              let mac = Data(base64Encoded: hmacKeyBase64) else {
            throw SyncCryptoError.invalidBase64
        }
        try self.init(encryptionKey: enc, hmacKey: mac)
    }

    /// Decrypts a Sync 1.5 encrypted BSO payload (`ciphertext`, `IV`, `hmac`).
    /// Verifies HMAC-SHA256 over the ASCII base64 `ciphertext` string before decrypting.
    public func decrypt(ciphertextBase64: String, ivBase64: String, hmacHex: String) throws -> Data {
        guard let expectedMAC = HexEncoding.decode(hmacHex), expectedMAC.count == 32 else {
            throw SyncCryptoError.invalidHMACFormat
        }

        let isValid = HMAC<SHA256>.isValidAuthenticationCode(
            expectedMAC,
            authenticating: Data(ciphertextBase64.utf8),
            using: SymmetricKey(data: hmacKey)
        )
        guard isValid else {
            throw SyncCryptoError.hmacMismatch
        }

        guard let ciphertext = Data(base64Encoded: ciphertextBase64),
              let iv = Data(base64Encoded: ivBase64) else {
            throw SyncCryptoError.invalidBase64
        }
        guard !ciphertext.isEmpty, ciphertext.count.isMultiple(of: kCCBlockSizeAES128) else {
            throw SyncCryptoError.invalidCiphertextLength
        }
        guard iv.count == kCCBlockSizeAES128 else {
            throw SyncCryptoError.invalidIVLength
        }

        var output = Data(count: ciphertext.count + kCCBlockSizeAES128)
        var outLength: size_t = 0
        let outputCapacity = output.count

        let status = output.withUnsafeMutableBytes { outBytes in
            ciphertext.withUnsafeBytes { inBytes in
                iv.withUnsafeBytes { ivBytes in
                    encryptionKey.withUnsafeBytes { keyBytes in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBytes.baseAddress,
                            encryptionKey.count,
                            ivBytes.baseAddress,
                            inBytes.baseAddress,
                            ciphertext.count,
                            outBytes.baseAddress,
                            outputCapacity,
                            &outLength
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else {
            throw SyncCryptoError.decryptionFailed(status)
        }
        output.count = outLength
        return output
    }

    public func decryptString(ciphertextBase64: String, ivBase64: String, hmacHex: String) throws -> String {
        let plaintext = try decrypt(
            ciphertextBase64: ciphertextBase64,
            ivBase64: ivBase64,
            hmacHex: hmacHex
        )
        guard let string = String(data: plaintext, encoding: .utf8) else {
            throw SyncCryptoError.invalidUTF8
        }
        return string
    }

    /// Encrypts plaintext into a Sync 1.5 encrypted BSO payload (`ciphertext`, `IV`, `hmac`)
    /// using AES-256-CBC (PKCS#7 padding) and HMAC-SHA256 over the ASCII base64 `ciphertext`.
    public func encrypt(_ plaintext: Data, iv: Data? = nil) throws -> EncryptedBSOPayload {
        let ivBytes: Data
        if let iv {
            guard iv.count == kCCBlockSizeAES128 else {
                throw SyncCryptoError.invalidIVLength
            }
            ivBytes = iv
        } else {
            var generated = Data(count: kCCBlockSizeAES128)
            for i in generated.indices {
                generated[i] = UInt8.random(in: 0...255)
            }
            ivBytes = generated
        }

        var output = Data(count: plaintext.count + kCCBlockSizeAES128)
        var outLength: size_t = 0
        let outputCapacity = output.count

        let status = output.withUnsafeMutableBytes { outBytes in
            plaintext.withUnsafeBytes { inBytes in
                ivBytes.withUnsafeBytes { ivPtr in
                    encryptionKey.withUnsafeBytes { keyBytes in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBytes.baseAddress,
                            encryptionKey.count,
                            ivPtr.baseAddress,
                            inBytes.baseAddress,
                            plaintext.count,
                            outBytes.baseAddress,
                            outputCapacity,
                            &outLength
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else {
            throw SyncCryptoError.encryptionFailed(status)
        }
        output.count = outLength

        let ciphertextBase64 = output.base64EncodedString()
        let ivBase64 = ivBytes.base64EncodedString()
        let mac = Data(
            HMAC<SHA256>.authenticationCode(
                for: Data(ciphertextBase64.utf8),
                using: SymmetricKey(data: hmacKey)
            )
        )
        return EncryptedBSOPayload(
            ciphertext: ciphertextBase64,
            iv: ivBase64,
            hmac: HexEncoding.encodeLower(mac)
        )
    }
}
