import Foundation

/// Finds the entries that belong to a website or an app, from their names
/// alone -- nothing is decrypted to answer the question.
///
/// It relies on the convention `pass` users share: a folder named after the
/// site, a file named after the account, e.g. `work/miro.com/alice.gpg`. A page
/// on `www.miro.com` or `eu.miro.com` matches it; an app matches through its
/// bundle identifier read as a reversed domain (`com.github.GitHubClient` ->
/// `github.com`) or through a folder named like its brand
/// (`org.telegram.desktop` -> `telegram/`).
///
/// Better matches come first. Nothing is guessed from substrings: `bank.com`
/// must not offer the passwords kept under `mybank.com`.
///
/// The rules of pasaporte-android's `CredentialMatcher`, with its tests; `apple`
/// joins the labels too generic to name a brand, as `google` is there.
public enum CredentialMatcher {
    public enum Target: Sendable, Equatable, Codable {
        /// A page's host or URL, as the system names the service.
        case web(String)
        /// A native app, by bundle identifier.
        case app(String)
    }

    public struct Match: Sendable, Equatable {
        public let item: PasswordStore.Item
        /// The account name to show and to fill: the entry's file name.
        public let username: String
        public let score: Int
    }

    public static let defaultLimit = 12
    private static let exact = 100
    private static let subdomain = 80
    private static let sibling = 60
    private static let brand = 40

    private static let genericLeaves: Set<String> = ["password", "pass", "login"]
    private static let genericLabels: Set<String> = ["android", "google", "apple", "app", "apps", "mobile", "client"]
    private static let twoPartSuffixes: Set<String> = ["co.uk", "org.uk", "com.au", "co.jp", "com.br", "co.ir"]
    private static let secondLevel: Set<String> = ["ac", "co", "com", "gov", "org", "net", "edu", "sch"]

    public static func find(
        _ items: [PasswordStore.Item], target: Target, limit: Int = defaultLimit
    ) -> [Match] {
        // Typed steps: one long chain is too slow for the compiler to type-check.
        // A passkey entry has no password to fill; the passkey flow offers it.
        let logins: [PasswordStore.Item] = items.filter { !PasskeyNames.isPasskeyName($0.name) }
        let matches: [Match] = logins.compactMap { item -> Match? in
            guard let points = score(item, target) else { return nil }
            return Match(item: item, username: username(of: item), score: points)
        }
        let ranked: [Match] = matches.sorted(by: ranksBefore)
        // An alias and its target are the same login; show it once.
        var seen = Set<String>()
        let unique: [Match] = ranked.filter { seen.insert($0.item.aliasOf ?? $0.item.name).inserted }
        return Array(unique.prefix(limit))
    }

    private static func ranksBefore(_ lhs: Match, _ rhs: Match) -> Bool {
        if lhs.score != rhs.score { return lhs.score > rhs.score }
        return lhs.item.name < rhs.item.name
    }

    /// `site/alice.gpg` -> `alice`; `site/alice/password.gpg` (one folder per account) -> `alice`.
    public static func username(of item: PasswordStore.Item) -> String {
        if genericLeaves.contains(item.leaf.lowercased()) && !item.folder.isEmpty {
            return item.folder.split(separator: "/").last.map(String.init) ?? item.leaf
        }
        return item.leaf
    }

    /// The domain an entry is filed under: its deepest folder named like a domain, or nil.
    public static func domain(of item: PasswordStore.Item) -> String? {
        item.folder.split(separator: "/").reversed()
            .compactMap { normalizeHost(String($0)) }
            .first { $0.contains(".") && RpIds.canonical($0) == $0 }
    }

    private static func score(_ item: PasswordStore.Item, _ target: Target) -> Int? {
        let folders = item.folder.split(separator: "/").map { $0.lowercased() }
        guard !folders.isEmpty else { return nil }
        switch target {
        case .web(let page):
            guard let host = normalizeHost(page) else { return nil }
            return folders.compactMap { domainScore(host, $0) }.max()
        case .app(let bundle):
            let identifier = bundle.lowercased()
            let labels = identifier.split(separator: ".").map(String.init)
            guard labels.count >= 2 else { return nil }
            let reversed = "\(labels[1]).\(labels[0])"
            return folders.compactMap { folder -> Int? in
                if folder == identifier { return exact }
                if domainScore(reversed, folder) != nil { return subdomain }
                // `telegram/` for org.telegram.desktop: a brand folder.
                if !folder.contains(".") && folder == labels[1] && !genericLabels.contains(labels[1]) { return brand }
                return nil
            }.max()
        }
    }

    /// How well a folder named like a domain covers [host]; nil when it does not.
    private static func domainScore(_ host: String, _ folder: String) -> Int? {
        guard let domain = normalizeHost(folder), domain.contains(".") else { return nil }
        if host == domain { return exact }
        if host.hasSuffix("." + domain) { return subdomain }
        // A folder for one subdomain also serves its siblings' sign-in:
        // `accounts.aut.ac.ir` for a page on `portal.aut.ac.ir`.
        if registrable(host) == registrable(domain) { return sibling }
        return nil
    }

    static func normalizeHost(_ value: String) -> String? {
        var host = value.trimmingCharacters(in: .whitespaces).lowercased()
        if let scheme = host.range(of: "://") { host = String(host[scheme.upperBound...]) }
        if let slash = host.firstIndex(of: "/") { host = String(host[..<slash]) }
        if let colon = host.firstIndex(of: ":") { host = String(host[..<colon]) }
        if host.hasPrefix("www.") { host = String(host.dropFirst(4)) }
        return host.isEmpty ? nil : host
    }

    /// The last two labels, or three for a two-part public suffix such as
    /// `ac.ir` or `co.uk`. Not the full public-suffix list, which is 200 KB
    /// for a rule this store never needs beyond a handful of country suffixes.
    public static func registrable(_ host: String) -> String {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count > 2 else { return host }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        let take = twoPartSuffixes.contains(lastTwo) || secondLevel.contains(String(labels[labels.count - 2])) ? 3 : 2
        return labels.suffix(take).joined(separator: ".")
    }
}
