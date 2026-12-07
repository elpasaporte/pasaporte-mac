import Foundation

/// A password store on disk, read for its entries' names only: a directory of
/// `.gpg` files, as `pass` and gopass keep it. Nothing here decrypts; gopass
/// does that (`Gopass`).
public struct PasswordStore: Sendable {
    public static let fileExtension = ".gpg"
    private static let maxDepth = 32

    public let root: URL

    public init(root: URL) {
        self.root = root
    }

    /// One `.gpg` file, named the way `pass` names it: its path without the extension.
    public struct Item: Sendable, Hashable {
        public let name: String
        /// The entry's real name when [name] reaches it through a symlink --
        /// a folder alias such as `mail.example.com -> mail`, kept so the same
        /// login matches under both domains. Nil for the real thing.
        public let aliasOf: String?

        public init(name: String, aliasOf: String? = nil) {
            self.name = name
            self.aliasOf = aliasOf
        }

        /// `aut/email/parham` -> `parham`.
        public var leaf: String { name.split(separator: "/").last.map(String.init) ?? name }

        /// `aut/email/parham` -> `aut/email`, empty at the top.
        public var folder: String {
            guard let slash = name.lastIndex(of: "/") else { return "" }
            return String(name[..<slash])
        }
    }

    /// Every entry, sorted by name. Hidden files and folders (`.git`,
    /// `.gopass`, `.public-keys`) are skipped.
    ///
    /// Symlinks are followed the way `pass ls` follows them, so an aliased
    /// folder lists its entries under both names -- but only when the link
    /// lands inside the store. A link out of it is ignored, and a link back up
    /// to an ancestor is not walked into twice.
    public func items() -> [Item] {
        guard let canonicalRoot = Self.realPath(root.path), isDirectory(canonicalRoot) else { return [] }
        var found: [Item] = []
        visit(root.path, prefix: "", ancestors: [canonicalRoot], canonicalRoot: canonicalRoot, found: &found)
        return found.sorted { $0.name < $1.name }
    }

    private func visit(
        _ directory: String, prefix: String, ancestors: Set<String>, canonicalRoot: String, found: inout [Item]
    ) {
        guard ancestors.count <= Self.maxDepth,
            let children = try? FileManager.default.contentsOfDirectory(atPath: directory)
        else { return }
        for child in children where !child.hasPrefix(".") {
            let path = directory + "/" + child
            guard let real = Self.realPath(path), real.hasPrefix(canonicalRoot + "/") else { continue }
            if isDirectory(real) {
                if !ancestors.contains(real) {
                    visit(
                        path, prefix: prefix + child + "/", ancestors: ancestors.union([real]),
                        canonicalRoot: canonicalRoot, found: &found)
                }
            } else if child.hasSuffix(Self.fileExtension) {
                let name = prefix + String(child.dropLast(Self.fileExtension.count))
                let realName = String(real.dropFirst(canonicalRoot.count + 1).dropLast(Self.fileExtension.count))
                found.append(Item(name: name, aliasOf: realName == name ? nil : realName))
            }
        }
    }

    private func isDirectory(_ path: String) -> Bool {
        var directory: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &directory) && directory.boolValue
    }

    /// The path with every symlink resolved, `/private` kept: `realpath(3)`.
    private static func realPath(_ path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}
