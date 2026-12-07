import Foundation

/// The `passkey:` lines of an entry's decrypted text. Lines are read and added
/// as they are; nothing else in the entry is touched, so an entry made by
/// gopass on another device keeps its shape.
public enum PasskeyLines {
    private static let prefix = PasskeyNames.key + ": "

    /// A passkey and the index of the line it came from.
    public struct Line: Sendable {
        public let index: Int
        public let passkey: Passkey
    }

    /// What `read` found: the passkeys, and why the lines it skipped could not be read.
    public struct Read: Sendable {
        public let lines: [Line]
        public let errors: [String]
    }

    public static func read(_ text: String) -> Read {
        var lines: [Line] = []
        var errors: [String] = []
        // The first line is the password, never a field.
        for (index, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated()
        where index > 0 && line.hasPrefix(prefix) {
            do {
                lines.append(Line(index: index, passkey: try Passkey.decode(String(line.dropFirst(prefix.count)))))
            } catch {
                errors.append("line \(index + 1): \(error)")
            }
        }
        return Read(lines: lines, errors: errors)
    }

    /// [text] with [passkey] added as a last line, the way gopass's `Add` adds
    /// one: a new entry gets an empty password line first.
    public static func append(_ text: String, _ passkey: Passkey) throws(PasskeyError) -> String {
        if isYAML(text) { throw PasskeyError("gopass keeps no passkeys in a YAML entry") }
        let base = text.isEmpty ? "\n" : text.hasSuffix("\n") ? text : text + "\n"
        return base + prefix + passkey.encode() + "\n"
    }

    /// [text] with the line at [index] holding [passkey] instead.
    public static func replace(_ text: String, at index: Int, with passkey: Passkey) throws(PasskeyError) -> String {
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard (1..<lines.count).contains(index), lines[index].hasPrefix(prefix) else {
            throw PasskeyError("line \(index) holds no passkey")
        }
        lines[index] = prefix + passkey.encode()
        return lines.joined(separator: "\n")
    }

    /// Whether gopass reads [text] as a YAML entry: a `---` line after the
    /// password, followed by a mapping (`key: value`).
    static func isYAML(_ text: String) -> Bool {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).dropFirst()
        guard let separator = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == "---" }) else {
            return false
        }
        let first = lines[(separator + 1)...].first { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return !trimmed.isEmpty && !trimmed.hasPrefix("#")
        }
        guard let first, let colon = first.firstIndex(of: ":"), colon != first.startIndex else { return false }
        let key = first[..<colon]
        let rest = first[first.index(after: colon)...]
        return !key.hasPrefix(" ") && !key.hasPrefix("-") && (rest.isEmpty || rest.hasPrefix(" "))
    }
}
