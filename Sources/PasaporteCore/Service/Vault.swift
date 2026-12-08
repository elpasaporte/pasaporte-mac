import Foundation

/// A password the system may offer, from an entry's name alone.
public struct PasswordIdentity: Codable, Sendable, Equatable {
    /// The domain the entry is filed under.
    public let service: String
    public let user: String
    /// The entry's name: what the extension asks the password of.
    public let record: String
}

/// A passkey the system may offer: read from its line, so its entry was decrypted.
public struct PasskeyIdentity: Codable, Sendable, Equatable {
    public let rpId: String
    public let userName: String
    public let credentialID: Data
    public let userHandle: Data
    public let record: String
}

public struct Identities: Codable, Sendable, Equatable {
    public let passwords: [PasswordIdentity]
    public let passkeys: [PasskeyIdentity]
    /// Entries that could not be read, and why; the rest are still listed.
    public let errors: [String]
}

/// The passkeys stored for one site.
public struct SitePasskeys: Codable, Sendable, Equatable {
    public let passkeys: [PasskeyIdentity]
    /// Lines that could not be read, and why; the rest are still listed.
    public let errors: [String]
}

public struct AssertionRequest: Codable, Sendable {
    public let rpId: String
    public let clientDataHash: Data
    /// The credential IDs the site allows; empty allows any.
    public let allowed: [Data]
    public let verified: Bool
    public let verificationRequired: Bool

    public init(rpId: String, clientDataHash: Data, allowed: [Data], verified: Bool, verificationRequired: Bool) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.allowed = allowed
        self.verified = verified
        self.verificationRequired = verificationRequired
    }
}

public struct AssertionResult: Codable, Sendable {
    public let credentialID: Data
    public let userHandle: Data
    public let userName: String
    public let authenticatorData: Data
    public let signature: Data
}

public struct RegistrationRequest: Codable, Sendable {
    public let rpId: String
    public let userName: String
    public let userDisplayName: String
    public let userHandle: Data
    public let supportedAlgorithms: [Int]
    /// The credential IDs the site already knows for this account.
    public let excluded: [Data]
    public let verified: Bool
    public let verificationRequired: Bool

    public init(
        rpId: String, userName: String, userDisplayName: String, userHandle: Data, supportedAlgorithms: [Int],
        excluded: [Data], verified: Bool, verificationRequired: Bool
    ) {
        self.rpId = rpId
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.userHandle = userHandle
        self.supportedAlgorithms = supportedAlgorithms
        self.excluded = excluded
        self.verified = verified
        self.verificationRequired = verificationRequired
    }
}

public struct RegistrationResult: Codable, Sendable {
    public let credentialID: Data
    public let attestationObject: Data
    /// The new passkey for the system's identity list; its record is the
    /// entry the passkey was written to.
    public let identity: PasskeyIdentity
}

public enum VaultError: Error, Equatable, CustomStringConvertible {
    /// The site already has a passkey of this store for the account.
    case excluded
    /// No stored passkey answers the request.
    case noPasskey(String)
    case passkey(String)
    case gopass(Gopass.Failure)

    public var description: String {
        switch self {
        case .excluded: "a passkey for this account is already stored"
        case .noPasskey(let rpId): "no passkey for \(rpId) in the store"
        case .passkey(let message): message
        case .gopass(let failure): failure.description
        }
    }
}

/// The store and gopass together: what the app, the agent and the tests use.
/// Names come from the store's folder; every secret comes from gopass.
public struct Vault: Sendable {
    public let store: PasswordStore
    public let gopass: Gopass

    public init(store: PasswordStore, gopass: Gopass) {
        self.store = store
        self.gopass = gopass
    }

    /// A write starts only while this long is left before the deadline: a
    /// write ended part way may have committed an entry that the caller never
    /// heard of, such as a passkey the site did not get.
    public static let writeTime: TimeInterval = 30

    /// The vault the settings describe: their gopass, and their store folder
    /// or else the one gopass's own config names. No gopass run ends past [deadline].
    public static func open(_ settings: Settings, until deadline: Date = .distantFuture) throws(VaultError) -> Vault {
        do {
            let gopass = try Gopass.locate(configured: settings.gopass).until(deadline)
            let path: String
            if let store = settings.store {
                path = Settings.expandingTilde(store)
            } else {
                path = try gopass.storePath()
            }
            return Vault(store: PasswordStore(root: URL(fileURLWithPath: path)), gopass: gopass)
        } catch {
            throw .gopass(error)
        }
    }

    /// This vault, with every gopass run ended by [deadline].
    public func until(_ deadline: Date) -> Vault {
        Vault(store: store, gopass: gopass.until(deadline))
    }

    /// Every identity for the system's list. Passwords come from names
    /// alone; passkeys need their entries decrypted, which only the entries
    /// under a `passkeys` folder are.
    public func identities() -> Identities {
        let items = store.items()
        // An alias is listed under its own domain too: that is what it is for.
        let passwords = items.filter { !PasskeyNames.isPasskeyName($0.name) }.compactMap { item in
            CredentialMatcher.domain(of: item).map {
                PasswordIdentity(service: $0, user: CredentialMatcher.username(of: item), record: item.name)
            }
        }
        var passkeys: [PasskeyIdentity] = []
        var errors: [String] = []
        for item in items where PasskeyNames.isPasskeyName(item.name) {
            do {
                let read = try readPasskeys(item.name)
                passkeys += read.lines.map { identity($0.passkey, record: item.name) }
                errors += read.errors.map { "\(item.name): \($0)" }
            } catch {
                errors.append("\(item.name): \(error)")
            }
        }
        return Identities(passwords: passwords, passkeys: passkeys, errors: errors)
    }

    /// The passwords that may fill a sign-in for [targets], best first.
    public func candidates(for targets: [CredentialMatcher.Target]) -> [PasswordIdentity] {
        let items = store.items()
        var seen = Set<String>()
        return targets.flatMap { target in
            CredentialMatcher.find(items, target: target).compactMap { match -> PasswordIdentity? in
                guard seen.insert(match.item.name).inserted else { return nil }
                let service = CredentialMatcher.domain(of: match.item) ?? match.item.folder
                return PasswordIdentity(service: service, user: match.username, record: match.item.name)
            }
        }
    }

    /// The passkeys stored for [rpId], decrypted to list them.
    public func passkeys(for rpId: String) throws(VaultError) -> SitePasskeys {
        var found: [PasskeyIdentity] = []
        var errors: [String] = []
        for item in PasskeyNames.names(for: rpId, in: store.items()) {
            let read = try readPasskeys(item.name)
            found += read.lines
                .filter { $0.passkey.rpId == rpId }
                .map { identity($0.passkey, record: item.name) }
            errors += read.errors.map { "\(item.name): \($0)" }
        }
        return SitePasskeys(passkeys: found, errors: errors)
    }

    public func password(for record: String) throws(VaultError) -> String {
        do {
            return try gopass.password(record)
        } catch {
            throw .gopass(error)
        }
    }

    /// Signs in with the newest allowed passkey for the request's RP ID. A
    /// counting passkey's counter is moved and committed before it signs.
    public func assert(_ request: AssertionRequest) throws(VaultError) -> AssertionResult {
        for item in PasskeyNames.names(for: request.rpId, in: store.items()) {
            let text = try entryText(item.name)
            guard
                let line = WebAuthn.choose(PasskeyLines.read(text).lines, rpId: request.rpId, allowed: request.allowed)
            else { continue }
            var passkey = line.passkey
            if passkey.counting {
                let updated: String
                do {
                    passkey = try passkey.advanced()
                    updated = try PasskeyLines.replace(text, at: line.index, with: passkey)
                } catch {
                    throw .passkey(error.message)
                }
                try write(item.name, updated)
            }
            do {
                let assertion = try WebAuthn.assert(
                    passkey, clientDataHash: request.clientDataHash, verified: request.verified,
                    verificationRequired: request.verificationRequired)
                return AssertionResult(
                    credentialID: assertion.credentialID, userHandle: assertion.userHandle, userName: passkey.userName,
                    authenticatorData: assertion.authenticatorData, signature: assertion.signature)
            } catch {
                throw .passkey(error.message)
            }
        }
        throw .noPasskey(request.rpId)
    }

    /// Makes a passkey and appends it to `passkeys/<rp-id>/<account>`, as gopass does.
    public func register(_ request: RegistrationRequest) throws(VaultError) -> RegistrationResult {
        guard RpIds.canonical(request.rpId) == request.rpId else { throw .passkey("invalid RP ID \"\(request.rpId)\"") }
        if !request.excluded.isEmpty {
            for item in PasskeyNames.names(for: request.rpId, in: store.items())
            where WebAuthn.isExcluded(request.excluded, try readPasskeys(item.name).lines.map(\.passkey)) {
                throw .excluded
            }
        }
        let registration: WebAuthn.Registration
        do {
            registration = try WebAuthn.register(
                rpId: request.rpId, userHandle: request.userHandle, userName: request.userName,
                userDisplayName: request.userDisplayName, supportedAlgorithms: request.supportedAlgorithms,
                verified: request.verified, verificationRequired: request.verificationRequired)
        } catch {
            throw .passkey(error.message)
        }
        let name = PasskeyNames.secretName(rpId: request.rpId, account: registration.passkey.accountName)
        let existing = try entry(name) ?? ""
        let updated: String
        do {
            updated = try PasskeyLines.append(existing, registration.passkey)
        } catch {
            throw .passkey(error.message)
        }
        try write(name, updated)
        return RegistrationResult(
            credentialID: registration.passkey.id, attestationObject: registration.attestationObject,
            identity: identity(registration.passkey, record: name))
    }

    private func identity(_ passkey: Passkey, record: String) -> PasskeyIdentity {
        PasskeyIdentity(
            rpId: passkey.rpId, userName: passkey.label, credentialID: passkey.id, userHandle: passkey.userHandle,
            record: record)
    }

    private func readPasskeys(_ name: String) throws(VaultError) -> PasskeyLines.Read {
        PasskeyLines.read(try entryText(name))
    }

    private func entryText(_ name: String) throws(VaultError) -> String {
        guard let text = try entry(name) else { throw .gopass(.notFound(name)) }
        return text
    }

    private func entry(_ name: String) throws(VaultError) -> String? {
        do {
            return try gopass.entry(name)
        } catch {
            throw .gopass(error)
        }
    }

    /// gopass's passkey store commits with no message of its own; this is the
    /// wording pasaporte-android uses for the same change.
    private func write(_ name: String, _ text: String) throws(VaultError) {
        guard gopass.deadline.timeIntervalSinceNow >= Self.writeTime else { throw .gopass(.late) }
        do {
            try gopass.write(name, text: text, message: "Save secret: \(name)")
        } catch {
            throw .gopass(error)
        }
    }
}
