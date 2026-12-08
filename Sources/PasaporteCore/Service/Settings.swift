import Foundation

/// The app's settings: one plain file, `$XDG_CONFIG_HOME/pasaporte/config`
/// (`~/.config/pasaporte/config` by default), of `key = "value"` lines.
///
/// A change rewrites only its own line; comments, blank lines and keys this
/// version does not know stay as they were. A file that is there but cannot be
/// read is never written over.
public struct Settings: Sendable, Equatable {
    /// The store's folder; empty means the folder gopass's own config names.
    public var store: String?
    /// The gopass binary; empty means the first one found in Homebrew's folders or on `PATH`.
    public var gopass: String?

    public init(store: String? = nil, gopass: String? = nil) {
        self.store = store
        self.gopass = gopass
    }

    public static func defaultURL(environment: [String: String] = ProcessInfo.processInfo.environment) -> URL {
        let base =
            environment["XDG_CONFIG_HOME"].flatMap { $0.isEmpty ? nil : $0 }
            ?? expandingTilde("~/.config", environment: environment)
        return URL(fileURLWithPath: base).appending(components: "pasaporte", "config")
    }

    /// The settings in [url]; defaults when there is no such file.
    public static func load(from url: URL) throws -> Settings {
        guard FileManager.default.fileExists(atPath: url.path) else { return Settings() }
        return parse(try String(contentsOf: url, encoding: .utf8))
    }

    public static func parse(_ text: String) -> Settings {
        var settings = Settings()
        for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
            guard let (key, value) = keyValue(line) else { continue }
            switch key {
            case "store": settings.store = value.isEmpty ? nil : value
            case "gopass": settings.gopass = value.isEmpty ? nil : value
            default: continue
            }
        }
        return settings
    }

    /// Writes the settings into [url], changing only the lines of the keys
    /// that changed. A symlinked file (dotfiles) is written where it points.
    public func save(to url: URL) throws {
        let fileManager = FileManager.default
        var target = url
        var text = ""
        if fileManager.fileExists(atPath: url.path) {
            target = url.resolvingSymlinksInPath()
            text = try String(contentsOf: target, encoding: .utf8)
        } else {
            try fileManager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        }
        let updated = Settings.updating(
            Settings.updating(text, key: "store", value: store), key: "gopass", value: gopass)
        if updated != text { try updated.write(to: target, atomically: true, encoding: .utf8) }
    }

    /// [text] with [key] set to [value] on its own line, or that line removed
    /// when [value] is nil. As `parse` reads the last line of a key, that is
    /// the line rewritten; the key's earlier lines are dropped. Every other
    /// line is kept byte for byte.
    public static func updating(_ text: String, key: String, value: String?) -> String {
        var lines = text.isEmpty ? [] : text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let trailingNewline = lines.last == ""
        if trailingNewline { lines.removeLast() }
        let line = value.map { "\(key) = \(quote($0))" }
        let indices = lines.indices.filter { keyValue(Substring(lines[$0]))?.0 == key }
        if let index = indices.last {
            if indices.count == 1 && keyValue(Substring(lines[index]))?.1 == value { return text }
            if let line { lines[index] = line } else { lines.remove(at: index) }
            for duplicate in indices.dropLast().reversed() { lines.remove(at: duplicate) }
        } else if let line {
            lines.append(line)
        } else {
            return text
        }
        return lines.joined(separator: "\n") + (lines.isEmpty ? "" : "\n")
    }

    /// `~` and `~/…` expanded with `HOME`.
    public static func expandingTilde(
        _ path: String, environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
        guard path == "~" || path.hasPrefix("~/") else { return path }
        let home = environment["HOME"] ?? NSHomeDirectory()
        return home + path.dropFirst()
    }

    private static func keyValue(_ line: Substring) -> (String, String)? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#"), let equals = trimmed.firstIndex(of: "=") else { return nil }
        let key = trimmed[..<equals].trimmingCharacters(in: .whitespaces)
        let raw = trimmed[trimmed.index(after: equals)...].trimmingCharacters(in: .whitespaces)
        return (key, unquote(raw))
    }

    private static func quote(_ value: String) -> String {
        "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    private static func unquote(_ raw: String) -> String {
        guard raw.count >= 2, raw.hasPrefix("\""), raw.hasSuffix("\"") else { return raw }
        var out = ""
        var escaped = false
        for c in raw.dropFirst().dropLast() {
            if escaped {
                out.append(c)
                escaped = false
            } else if c == "\\" {
                escaped = true
            } else {
                out.append(c)
            }
        }
        return out
    }
}
