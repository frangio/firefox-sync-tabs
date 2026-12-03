import Foundation

public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ string: String) -> Data? {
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

public enum HexEncoding {
    public static func decode(_ string: String) -> Data? {
        let chars = Array(string.utf8)
        guard chars.count % 2 == 0 else { return nil }
        var data = Data(capacity: chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let hi = hexValue(chars[i]), let lo = hexValue(chars[i + 1]) else {
                return nil
            }
            data.append((hi << 4) | lo)
            i += 2
        }
        return data
    }

    public static func encodeLower(_ data: Data) -> String {
        let alphabet = Array("0123456789abcdef".utf8)
        var out = [UInt8]()
        out.reserveCapacity(data.count * 2)
        for byte in data {
            out.append(alphabet[Int(byte >> 4)])
            out.append(alphabet[Int(byte & 0x0f)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    private static func hexValue(_ ascii: UInt8) -> UInt8? {
        switch ascii {
        case 48...57: return ascii - 48
        case 65...70: return ascii - 65 + 10
        case 97...102: return ascii - 97 + 10
        default: return nil
        }
    }
}
