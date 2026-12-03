import CryptoKit
import Foundation

enum HawkError: String, LocalizedError {
    case missingHost = "URL is missing a host for Hawk authentication."
    case invalidTimestamp = "Invalid timestamp for Hawk authentication."
    case invalidHeaderField = "Invalid characters in Hawk header parameter."
}

struct HawkAuth: Sendable {
    static func authorizationHeader(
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

        let extField = ext.isEmpty ? "" : "ext=\"\(ext)\", "
        return "Hawk id=\"\(id)\", ts=\"\(timestamp)\", nonce=\"\(nonce)\", \(extField)mac=\"\(mac)\""
    }

    static func randomNonce() -> String {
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
