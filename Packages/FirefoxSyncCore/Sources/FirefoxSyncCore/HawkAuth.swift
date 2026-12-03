import CryptoKit
import Foundation

public enum HawkError: Error, LocalizedError, Equatable {
    case missingHost
    case invalidTimestamp
    case invalidHeaderField

    public var errorDescription: String? {
        switch self {
        case .missingHost: return "URL is missing a host for Hawk authentication."
        case .invalidTimestamp: return "Invalid timestamp for Hawk authentication."
        case .invalidHeaderField: return "Invalid characters in Hawk header parameter."
        }
    }
}

public struct HawkAuth: Sendable {
    public static func authorizationHeader(
        method: String,
        url: URL,
        id: String,
        key: String,
        timestamp: Int64,
        nonce: String,
        ext: String = ""
    ) throws -> String {
        guard timestamp > 0 else {
            throw HawkError.invalidTimestamp
        }
        guard !id.isEmpty,
              !nonce.isEmpty,
              isSafeHeaderValue(id),
              isSafeHeaderValue(nonce),
              isSafeHeaderValue(ext) else {
            throw HawkError.invalidHeaderField
        }
        guard let host = url.host, !host.isEmpty else {
            throw HawkError.missingHost
        }

        let port = url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443)
        let pathAndQuery = requestResource(from: url)
        let normalized = [
            "hawk.1.header",
            String(timestamp),
            nonce,
            method.uppercased(),
            pathAndQuery,
            host.lowercased(),
            String(port),
            "", // payload hash (empty for GET)
            ext,
            "", // trailing newline
        ].joined(separator: "\n")

        let mac = Data(
            HMAC<SHA256>.authenticationCode(
                for: Data(normalized.utf8),
                using: SymmetricKey(data: Data(key.utf8))
            )
        ).base64EncodedString()

        if ext.isEmpty {
            return "Hawk id=\"\(id)\", ts=\"\(timestamp)\", nonce=\"\(nonce)\", mac=\"\(mac)\""
        } else {
            return "Hawk id=\"\(id)\", ts=\"\(timestamp)\", nonce=\"\(nonce)\", ext=\"\(ext)\", mac=\"\(mac)\""
        }
    }

    public static func randomNonce() -> String {
        Base64URL.encode(randomBytes(6))
    }

    private static func isSafeHeaderValue(_ value: String) -> Bool {
        !value.unicodeScalars.contains { scalar in
            scalar.value < 0x20 || scalar.value == 0x7f || scalar == "\"" || scalar == "\\"
        }
    }

    private static func requestResource(from url: URL) -> String {
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let rawPath = components?.percentEncodedPath ?? url.path
        let path = rawPath.isEmpty ? "/" : rawPath
        if let query = components?.percentEncodedQuery, !query.isEmpty {
            return "\(path)?\(query)"
        }
        return path
    }
}
