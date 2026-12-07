import Foundation

/// Where gopass keeps passkeys, read from entry names alone.
///
/// gopass 1.17.6 stores the passkeys of one account in an entry named
/// `passkeys/<rp-id>/<account>`, one `passkey: <json>` line per passkey. It also
/// finds them in any other folder named `passkeys`, such as
/// `team/passkeys/<rp-id>/<account>` in a shared store, but writes new ones
/// only below `passkeys`.
///
/// The name is only an index: which site a passkey belongs to is decided by
/// the `rpId` inside the encrypted line.
public enum PasskeyNames {
    /// The folder new passkeys are written to, gopass's default `passkey.prefix`.
    public static let prefix = "passkeys"

    /// The key of the lines that hold a passkey.
    public static let key = "passkey"

    private static let maxNameBytes = 100
    private static let windowsDevices: Set<String> =
        Set(["CON", "PRN", "AUX", "NUL"] + (1...9).flatMap { ["COM\($0)", "LPT\($0)"] })

    /// The RP ID the name files its entry under, or nil when it is not a passkey entry.
    public static func rpId(of name: String) -> String? {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 3 else { return nil }
        let (folder, rpId, account) = (parts[parts.count - 3], parts[parts.count - 2], parts[parts.count - 1])
        guard !rpId.isEmpty, !account.isEmpty, folder.lowercased() == prefix else { return nil }
        return rpId.lowercased()
    }

    public static func isPasskeyName(_ name: String) -> Bool { rpId(of: name) != nil }

    /// Whether [name] is in the folder new passkeys are written to, rather than a shared one.
    public static func isOwn(_ name: String) -> Bool { name.hasPrefix(prefix + "/") && rpId(of: name) != nil }

    /// The entries that may hold passkeys for [rpId], own ones first, as
    /// gopass orders them. Nothing is decrypted.
    public static func names(for rpId: String, in items: [PasswordStore.Item]) -> [PasswordStore.Item] {
        items
            .filter { self.rpId(of: $0.name) == rpId.lowercased() }
            .sorted { a, b in
                let (ownA, ownB) = (isOwn(a.name), isOwn(b.name))
                return ownA != ownB ? ownA : a.name < b.name
            }
    }

    /// The entry a new passkey for [account] at [rpId] goes to.
    public static func secretName(rpId: String, account: String) -> String { "\(prefix)/\(rpId)/\(account)" }

    /// gopass's `sanitizeName`: an account name that is safe as one element of
    /// an entry name on every platform, or an empty string when nothing usable
    /// is left.
    public static func sanitize(_ value: String) -> String {
        var mapped = String.UnicodeScalarView()
        for scalar in value.unicodeScalars {
            if scalar.isASCII && "/\\<>:\"|?*".unicodeScalars.contains(scalar) {
                // Separators, and the characters Windows reserves in file names.
                mapped.append("_")
            } else if isPrintable(scalar) {
                mapped.append(scalar)
            }
        }
        var result = truncateUTF8(String(mapped), max: maxNameBytes)
        let trim: Set<Character> = [".", " "]
        result = String(result.drop { trim.contains($0) })
        while let last = result.last, trim.contains(last) { result.removeLast() }
        var device = result.uppercased()
        if let dot = device.firstIndex(of: ".") { device = String(device[..<dot]) }
        while device.hasSuffix(" ") { device.removeLast() }
        if windowsDevices.contains(device) { result = "_" + result }
        return result
    }

    /// Go's `unicode.IsPrint`: no control or format characters, nothing
    /// unassigned or private, and no space but U+0020.
    private static func isPrintable(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .unassigned, .control, .format, .privateUse, .surrogate, .lineSeparator, .paragraphSeparator:
            return false
        case .spaceSeparator:
            return scalar == " "
        default:
            return true
        }
    }

    /// The longest prefix of [value] that fits in [max] bytes of UTF-8, never splitting a character.
    private static func truncateUTF8(_ value: String, max: Int) -> String {
        var out = String.UnicodeScalarView()
        var bytes = 0
        for scalar in value.unicodeScalars {
            let size = String(scalar).utf8.count
            if bytes + size > max { break }
            out.append(scalar)
            bytes += size
        }
        return String(out)
    }
}
