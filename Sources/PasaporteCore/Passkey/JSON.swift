import Foundation

/// A JSON value that keeps the order of an object's members and the text of
/// its numbers, so that a passkey line read and written back is the same
/// bytes. `JSONSerialization` keeps neither.
public indirect enum JSONValue: Equatable, Sendable {
    public struct Member: Equatable, Sendable {
        public var key: String
        public var value: JSONValue
    }

    case object([Member])
    case array([JSONValue])
    case string(String)
    /// A number as it was written: JSON numbers are kept as text.
    case number(String)
    case bool(Bool)
    case null

    /// The value of the first member named [key], in any case, as Go's decoder matches names.
    public subscript(member key: String) -> JSONValue? {
        guard case .object(let members) = self else { return nil }
        return members.first { $0.key == key }?.value
            ?? members.first { $0.key.caseInsensitiveCompare(key) == .orderedSame }?.value
    }

    /// This object with [key] set to [value]: in place when present, else last.
    func setting(_ key: String, to value: JSONValue) -> JSONValue {
        guard case .object(var members) = self else { return self }
        if let index = members.firstIndex(where: { $0.key == key }) {
            members[index].value = value
        } else {
            members.append(Member(key: key, value: value))
        }
        return .object(members)
    }

    /// Compact JSON on one line, escaped as Go's `encoding/json` escapes with HTML escaping off.
    public func encoded() -> String {
        var out = ""
        write(to: &out)
        return out
    }

    private func write(to out: inout String) {
        switch self {
        case .object(let members):
            out += "{"
            for (i, member) in members.enumerated() {
                if i > 0 { out += "," }
                JSONValue.quote(member.key, to: &out)
                out += ":"
                member.value.write(to: &out)
            }
            out += "}"
        case .array(let values):
            out += "["
            for (i, value) in values.enumerated() {
                if i > 0 { out += "," }
                value.write(to: &out)
            }
            out += "]"
        case .string(let value): JSONValue.quote(value, to: &out)
        case .number(let text): out += text
        case .bool(let value): out += value ? "true" : "false"
        case .null: out += "null"
        }
    }

    static func quote(_ value: String, to out: inout String) {
        out += "\""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{2028}", "\u{2029}": out += String(format: "\\u%04x", scalar.value)
            default:
                if scalar.value < 0x20 {
                    out += String(format: "\\u%04x", scalar.value)
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        out += "\""
    }

    /// Reads one JSON value; anything after it but white space is an error.
    public static func parse(_ text: String) throws(PasskeyError) -> JSONValue {
        var parser = Parser(bytes: Array(text.utf8))
        let value = try parser.value(depth: 0)
        parser.skipSpace()
        guard parser.index == parser.bytes.count else { throw PasskeyError("invalid JSON: trailing data") }
        return value
    }

    private struct Parser {
        let bytes: [UInt8]
        var index = 0
        private static let maxDepth = 64

        init(bytes: [UInt8]) {
            self.bytes = bytes
        }

        mutating func skipSpace() {
            while index < bytes.count, [0x20, 0x09, 0x0a, 0x0d].contains(bytes[index]) { index += 1 }
        }

        mutating func value(depth: Int) throws(PasskeyError) -> JSONValue {
            guard depth < Parser.maxDepth else { throw PasskeyError("invalid JSON: nested too deeply") }
            skipSpace()
            guard index < bytes.count else { throw PasskeyError("invalid JSON: unexpected end") }
            switch bytes[index] {
            case UInt8(ascii: "{"): return try object(depth: depth)
            case UInt8(ascii: "["): return try array(depth: depth)
            case UInt8(ascii: "\""): return .string(try string())
            case UInt8(ascii: "t"): try literal("true"); return .bool(true)
            case UInt8(ascii: "f"): try literal("false"); return .bool(false)
            case UInt8(ascii: "n"): try literal("null"); return .null
            default: return .number(try number())
            }
        }

        private mutating func object(depth: Int) throws(PasskeyError) -> JSONValue {
            index += 1
            var members: [Member] = []
            skipSpace()
            if peek(UInt8(ascii: "}")) { return .object(members) }
            while true {
                skipSpace()
                guard index < bytes.count, bytes[index] == UInt8(ascii: "\"") else {
                    throw PasskeyError("invalid JSON: expected a member name")
                }
                let key = try string()
                skipSpace()
                try expect(UInt8(ascii: ":"))
                members.append(Member(key: key, value: try value(depth: depth + 1)))
                skipSpace()
                if peek(UInt8(ascii: "}")) { return .object(members) }
                try expect(UInt8(ascii: ","))
            }
        }

        private mutating func array(depth: Int) throws(PasskeyError) -> JSONValue {
            index += 1
            var values: [JSONValue] = []
            skipSpace()
            if peek(UInt8(ascii: "]")) { return .array(values) }
            while true {
                values.append(try value(depth: depth + 1))
                skipSpace()
                if peek(UInt8(ascii: "]")) { return .array(values) }
                try expect(UInt8(ascii: ","))
            }
        }

        /// Consumes [byte] when it is next.
        private mutating func peek(_ byte: UInt8) -> Bool {
            guard index < bytes.count, bytes[index] == byte else { return false }
            index += 1
            return true
        }

        private mutating func expect(_ byte: UInt8) throws(PasskeyError) {
            guard peek(byte) else { throw PasskeyError("invalid JSON: expected \(Character(UnicodeScalar(byte)))") }
        }

        private mutating func literal(_ word: String) throws(PasskeyError) {
            let utf8 = Array(word.utf8)
            guard index + utf8.count <= bytes.count, Array(bytes[index..<index + utf8.count]) == utf8 else {
                throw PasskeyError("invalid JSON: unexpected character")
            }
            index += utf8.count
        }

        private mutating func number() throws(PasskeyError) -> String {
            let start = index
            _ = peek(UInt8(ascii: "-"))
            guard index < bytes.count, isDigit(bytes[index]) else {
                throw PasskeyError("invalid JSON: unexpected character")
            }
            if bytes[index] == UInt8(ascii: "0") { index += 1 } else { digits() }
            if peek(UInt8(ascii: ".")) {
                guard index < bytes.count, isDigit(bytes[index]) else { throw PasskeyError("invalid JSON: number") }
                digits()
            }
            if index < bytes.count, bytes[index] == UInt8(ascii: "e") || bytes[index] == UInt8(ascii: "E") {
                index += 1
                if !peek(UInt8(ascii: "+")) { _ = peek(UInt8(ascii: "-")) }
                guard index < bytes.count, isDigit(bytes[index]) else { throw PasskeyError("invalid JSON: number") }
                digits()
            }
            return String(decoding: bytes[start..<index], as: UTF8.self)
        }

        private mutating func digits() {
            while index < bytes.count, isDigit(bytes[index]) { index += 1 }
        }

        private func isDigit(_ byte: UInt8) -> Bool { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) }

        private mutating func string() throws(PasskeyError) -> String {
            index += 1
            var scalars = String.UnicodeScalarView()
            var run = index
            func flush(_ end: Int) throws(PasskeyError) {
                guard let text = String(validating: bytes[run..<end], as: UTF8.self) else {
                    throw PasskeyError("invalid JSON: not UTF-8")
                }
                scalars.append(contentsOf: text.unicodeScalars)
            }
            while index < bytes.count {
                let byte = bytes[index]
                if byte == UInt8(ascii: "\"") {
                    try flush(index)
                    index += 1
                    return String(scalars)
                }
                if byte < 0x20 { throw PasskeyError("invalid JSON: control character in a string") }
                if byte != UInt8(ascii: "\\") {
                    index += 1
                    continue
                }
                try flush(index)
                index += 1
                guard index < bytes.count else { break }
                let escape = bytes[index]
                index += 1
                switch escape {
                case UInt8(ascii: "\""): scalars.append("\"")
                case UInt8(ascii: "\\"): scalars.append("\\")
                case UInt8(ascii: "/"): scalars.append("/")
                case UInt8(ascii: "b"): scalars.append("\u{08}")
                case UInt8(ascii: "f"): scalars.append("\u{0c}")
                case UInt8(ascii: "n"): scalars.append("\n")
                case UInt8(ascii: "r"): scalars.append("\r")
                case UInt8(ascii: "t"): scalars.append("\t")
                case UInt8(ascii: "u"): scalars.append(try unicodeEscape())
                default: throw PasskeyError("invalid JSON: unknown escape")
                }
                run = index
            }
            throw PasskeyError("invalid JSON: unterminated string")
        }

        /// The four hex digits after `\u`, joined with a low surrogate that follows.
        private mutating func unicodeEscape() throws(PasskeyError) -> Unicode.Scalar {
            let high = try hex4()
            if (0xd800..<0xdc00).contains(high), index + 1 < bytes.count,
                bytes[index] == UInt8(ascii: "\\"), bytes[index + 1] == UInt8(ascii: "u")
            {
                let saved = index
                index += 2
                let low = try hex4()
                if (0xdc00..<0xe000).contains(low) {
                    return Unicode.Scalar(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)) ?? "\u{fffd}"
                }
                index = saved
            }
            // A lone surrogate becomes U+FFFD, as in Go.
            return Unicode.Scalar(high) ?? "\u{fffd}"
        }

        private mutating func hex4() throws(PasskeyError) -> UInt32 {
            guard index + 4 <= bytes.count,
                let value = UInt32(String(decoding: bytes[index..<index + 4], as: UTF8.self), radix: 16)
            else { throw PasskeyError("invalid JSON: bad \\u escape") }
            index += 4
            return value
        }
    }
}
