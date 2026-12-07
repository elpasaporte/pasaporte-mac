import Foundation

/// A passkey that cannot be read, made or used.
public struct PasskeyError: Error, Equatable, CustomStringConvertible {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    public var description: String { message }
}

/// WebAuthn's base64url: no padding when written, padding accepted when read.
public enum Base64URL {
    public static func encode(_ bytes: Data) -> String {
        bytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ text: String) throws(PasskeyError) -> Data {
        if text.contains(where: { $0 == "\r" || $0 == "\n" }) {
            throw PasskeyError("invalid base64url value: line break")
        }
        if text.contains(where: { $0 == "+" || $0 == "/" }) { throw PasskeyError("invalid base64url value") }
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let remainder = standard.count % 4
        if remainder == 1 { throw PasskeyError("invalid base64url value") }
        if remainder > 0 { standard += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: standard) else { throw PasskeyError("invalid base64url value") }
        return data
    }
}

/// The CBOR that WebAuthn needs, written in CTAP2's canonical form: shortest
/// heads, map keys sorted by major type, then length, then bytes. gopass's
/// `cbor.go` writes the same bytes.
enum CBOR {
    private static let majorUnsigned: UInt8 = 0
    private static let majorNegative: UInt8 = 1
    private static let majorBytes: UInt8 = 2
    private static let majorText: UInt8 = 3
    private static let majorMap: UInt8 = 5

    static func int(_ value: Int64) -> Data {
        value < 0 ? head(majorNegative, UInt64(-1 - value)) : head(majorUnsigned, UInt64(value))
    }

    static func bytes(_ value: Data) -> Data { head(majorBytes, UInt64(value.count)) + value }

    static func text(_ value: String) -> Data {
        let utf8 = Data(value.utf8)
        return head(majorText, UInt64(utf8.count)) + utf8
    }

    static func map(_ pairs: [(Data, Data)]) -> Data {
        let sorted = pairs.sorted { a, b in
            let (ka, kb) = (a.0, b.0)
            let (majorA, majorB) = (ka[ka.startIndex] >> 5, kb[kb.startIndex] >> 5)
            if majorA != majorB { return majorA < majorB }
            if ka.count != kb.count { return ka.count < kb.count }
            return ka.lexicographicallyPrecedes(kb)
        }
        var out = head(majorMap, UInt64(pairs.count))
        for (key, value) in sorted {
            out += key
            out += value
        }
        return out
    }

    static func bigEndian(_ value: UInt64, size: Int) -> Data {
        Data((0..<size).map { i in UInt8(truncatingIfNeeded: value >> (8 * UInt64(size - 1 - i))) })
    }

    private static func head(_ major: UInt8, _ argument: UInt64) -> Data {
        let type = major << 5
        switch argument {
        case ..<24: return Data([type | UInt8(argument)])
        case ...0xff: return Data([type | 24, UInt8(argument)])
        case ...0xffff: return Data([type | 25]) + bigEndian(argument, size: 2)
        case ...0xffff_ffff: return Data([type | 26]) + bigEndian(argument, size: 4)
        default: return Data([type | 27]) + bigEndian(argument, size: 8)
        }
    }
}
