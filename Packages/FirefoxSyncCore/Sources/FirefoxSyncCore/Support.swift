import Foundation

enum Base64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: base64)
    }

    /// Whether `value` is 1 to `maxLength` base64url characters, safe to put in a URL path or fragment.
    static func isToken(_ value: String, maxLength: Int) -> Bool {
        (1...maxLength).contains(value.count) && value.unicodeScalars.allSatisfy { scalar in
            (scalar >= "A" && scalar <= "Z") ||
            (scalar >= "a" && scalar <= "z") ||
            (scalar >= "0" && scalar <= "9") ||
            scalar == "-" || scalar == "_"
        }
    }
}

func randomBytes(_ count: Int) -> Data {
    Data((0..<count).map { _ in UInt8.random(in: 0...255) })
}

extension URLComponents {
    /// Whether the URL uses one of `schemes`, has a host, and has no user or password,
    /// which could disguise the real host (`https://trusted.com@evil.example`).
    public func isWebURL(schemes: Set<String> = ["https"]) -> Bool {
        guard let scheme = scheme?.lowercased(), schemes.contains(scheme),
              let host, !host.isEmpty else {
            return false
        }
        return user == nil && password == nil
    }
}

enum HexEncoding {
    static func decode(_ string: String) -> Data? {
        let digits = string.utf8.compactMap { Character(UnicodeScalar($0)).hexDigitValue }
        guard digits.count == string.utf8.count, digits.count.isMultiple(of: 2) else { return nil }
        return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(digits[$0] << 4 | digits[$0 + 1]) })
    }

    static func encodeLower(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

extension Data {
    /// Decodes this JSON as `type`, which is usually inferred from where the result goes.
    func decodedJSON<T: Decodable>(_ type: T.Type = T.self) throws -> T {
        try JSONDecoder().decode(type, from: self)
    }
}

extension URLSessionConfiguration {
    /// An ephemeral configuration that stores no cookies, credentials, or cached responses.
    public static var stateless: URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return configuration
    }
}

/// An error enum whose raw values are its descriptions.
extension LocalizedError where Self: RawRepresentable, RawValue == String {
    var errorDescription: String? { rawValue }
}
