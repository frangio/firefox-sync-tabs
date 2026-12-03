import CryptoKit
import Foundation

public enum CloseTabsCommandError: Error, LocalizedError, Equatable {
    case unsupportedDevice
    case mismatchedKeys
    case invalidCommandKeys

    public var errorDescription: String? {
        switch self {
        case .unsupportedDevice:
            return "This device can't close tabs remotely. Update Firefox on it and try again."
        case .mismatchedKeys:
            return "This device's Sync keys are out of date. Open Firefox on it and try again."
        case .invalidCommandKeys:
            return "This device advertised invalid close-tab keys."
        }
    }
}

/// The Mozilla Accounts "close tabs" device command (`close-uri/v1`), which Firefox 133+
/// handles by closing every tab whose URL exactly matches one of the given URLs.
public enum CloseTabsCommand {
    public static let name = "https://identity.mozilla.com/cmd/close-uri/v1"
    /// Matches application-services; the command is dropped if the target stays offline longer.
    static let ttlSeconds = 2 * 24 * 3600

    private struct CommandKeysBundle: Decodable {
        let kid: String
        let IV: String
        let hmac: String
        let ciphertext: String
    }

    private struct CommandPublicKeys: Decodable {
        let publicKey: String
        let authSecret: String
    }

    /// Builds the `payload` object for `POST /v1/account/devices/invoke_command`.
    ///
    /// `commandKeys` is the target device's `availableCommands[close-uri]` value: a JSON
    /// Sync 1.5 record encrypted with kSync that wraps the device's WebPush keys.
    public static func encryptedPayload(
        urls: [URL],
        commandKeys: String,
        syncKey: ScopedKey,
        ephemeralKey: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey(),
        salt: Data? = nil
    ) throws -> [String: String] {
        let bundle = try JSONDecoder().decode(CommandKeysBundle.self, from: Data(commandKeys.utf8))
        // The bundle's kid is the hex of the fingerprint half of our "<timestamp>-<b64url>" kid.
        guard let fingerprint = syncKey.kid.split(separator: "-", maxSplits: 1).dropFirst().first,
              let expected = Base64URL.decode(String(fingerprint)),
              HexEncoding.decode(bundle.kid) == expected else {
            throw CloseTabsCommandError.mismatchedKeys
        }
        let plaintext = try SyncKeyBundle(kSyncBase64URL: syncKey.k).decrypt(
            ciphertextBase64: bundle.ciphertext,
            ivBase64: bundle.IV,
            hmacHex: bundle.hmac
        )
        let keys = try JSONDecoder().decode(CommandPublicKeys.self, from: plaintext)
        guard let publicKeyData = Base64URL.decode(keys.publicKey),
              let receiverKey = try? P256.KeyAgreement.PublicKey(x963Representation: publicKeyData),
              let authSecret = Base64URL.decode(keys.authSecret), authSecret.count == 16 else {
            throw CloseTabsCommandError.invalidCommandKeys
        }

        let message = try JSONSerialization.data(withJSONObject: ["urls": urls.map(\.absoluteString)])
        let encrypted = try WebPushEncryption.encrypt(
            message,
            receiverKey: receiverKey,
            authSecret: authSecret,
            ephemeralKey: ephemeralKey,
            salt: salt
        )
        return ["encrypted": Base64URL.encode(encrypted)]
    }
}

/// RFC 8291 WebPush message encryption with RFC 8188 `aes128gcm` content coding,
/// written as a single record.
enum WebPushEncryption {
    static func encrypt(
        _ plaintext: Data,
        receiverKey: P256.KeyAgreement.PublicKey,
        authSecret: Data,
        ephemeralKey: P256.KeyAgreement.PrivateKey,
        salt: Data? = nil
    ) throws -> Data {
        let salt = salt ?? Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let receiverPublic = receiverKey.x963Representation
        let senderPublic = ephemeralKey.publicKey.x963Representation

        let sharedSecret = try ephemeralKey.sharedSecretFromKeyAgreement(with: receiverKey)
        let ikm = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: authSecret,
            sharedInfo: Data("WebPush: info\0".utf8) + receiverPublic + senderPublic,
            outputByteCount: 32
        )
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: Data("Content-Encoding: aes128gcm\0".utf8),
            outputByteCount: 16
        )
        let nonce = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: Data("Content-Encoding: nonce\0".utf8),
            outputByteCount: 12
        ).withUnsafeBytes { Data($0) }

        // One final record: plaintext, the 0x02 last-record delimiter, and the 16-byte tag.
        let sealed = try AES.GCM.seal(plaintext + [0x02], using: key, nonce: AES.GCM.Nonce(data: nonce))
        let recordSize = UInt32(max(4096, plaintext.count + 1 + 16))

        var header = salt
        withUnsafeBytes(of: recordSize.bigEndian) { header.append(contentsOf: $0) }
        header.append(UInt8(senderPublic.count))
        header.append(senderPublic)
        return header + sealed.ciphertext + sealed.tag
    }
}
