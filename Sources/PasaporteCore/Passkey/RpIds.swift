import Foundation

/// Relying party IDs as gopass stores them.
///
/// On the Mac the system checks a page's RP ID against its origin before it
/// asks a credential provider, and passes the provider the RP ID alone, so
/// this only has to say whether an RP ID is a domain in gopass's form.
public enum RpIds {
    private static let maxDomain = 253
    private static let maxLabel = 63

    /// [host] as gopass stores an RP ID -- ASCII, lower case -- or nil when it
    /// is not a domain. An internationalized name must already be in its
    /// `xn--` form: the system hands RP IDs over that way.
    public static func canonical(_ host: String) -> String? {
        guard !host.isEmpty, host.unicodeScalars.allSatisfy(\.isASCII) else { return nil }
        let ascii = host.lowercased()
        guard ascii.utf8.count <= maxDomain else { return nil }
        let labels = ascii.split(separator: ".", omittingEmptySubsequences: false)
        for label in labels where label.isEmpty || label.utf8.count > maxLabel || !label.allSatisfy(isLabelCharacter) {
            return nil
        }
        if let last = labels.last, isNumeric(last) { return nil }
        return ascii
    }

    private static func isLabelCharacter(_ c: Character) -> Bool {
        ("a"..."z").contains(c) || ("0"..."9").contains(c) || c == "-" || c == "_"
    }

    /// A last label of digits (or `0x` and hex digits) makes an IP address, not a domain.
    private static func isNumeric(_ label: Substring) -> Bool {
        if label.hasPrefix("0x") { return label.dropFirst(2).allSatisfy(\.isHexDigit) }
        return label.allSatisfy(\.isNumber)
    }
}
