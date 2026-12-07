import CryptoKit
import Foundation

/// One passkey: one `passkey: <json>` line of a gopass entry (schema version 1
/// of gopass 1.17.6's `credentialJSON`).
///
/// A passkey read from a line keeps that line's JSON object, members this
/// version does not know included, so that writing it back -- only ever to
/// move its signature counter -- changes nothing else.
public struct Passkey: Sendable {
    public let id: Data
    public let rpId: String
    public let userHandle: Data
    public let userName: String
    public let userDisplayName: String
    public let key: PasskeyKey
    /// Zero for a synced passkey; greater than zero opts it in to counting.
    public let signCount: Int64
    public let backupEligible: Bool
    public let backupState: Bool
    public let created: Date?
    private let json: JSONValue

    static let schemaVersion = 1
    static let newIDBytes = 32
    static let maxIDBytes = 1023
    static let maxUserHandleBytes = 64
    static let maxSignCount: Int64 = 0xffff_ffff
    private static let signCountKey = "signCount"

    public var counting: Bool { signCount > 0 }

    /// The line's JSON, compact and on one line.
    public func encode() -> String { json.encoded() }

    /// The same passkey with its counter one higher, as gopass's `Advance`.
    public func advanced() throws(PasskeyError) -> Passkey {
        guard counting else { return self }
        guard signCount < Self.maxSignCount else { throw PasskeyError("signature counter is exhausted") }
        let next = signCount + 1
        return Passkey(
            id: id, rpId: rpId, userHandle: userHandle, userName: userName, userDisplayName: userDisplayName,
            key: key, signCount: next, backupEligible: backupEligible, backupState: backupState, created: created,
            json: json.setting(Self.signCountKey, to: .number(String(next))))
    }

    /// `alice (Alice)`, as gopass labels an account.
    public var label: String {
        let name = userName.trimmingCharacters(in: .whitespaces)
        let display = userDisplayName.trimmingCharacters(in: .whitespaces)
        if !name.isEmpty && !display.isEmpty && userName != userDisplayName {
            return "\(userName) (\(userDisplayName))"
        }
        if !name.isEmpty { return userName }
        if !display.isEmpty { return userDisplayName }
        return Base64URL.encode(id)
    }

    /// The entry name gopass would choose for this passkey's account.
    public var accountName: String {
        if let name = [userName, userDisplayName].map(PasskeyNames.sanitize).first(where: { !$0.isEmpty }) {
            return name
        }
        return id.count > Self.newIDBytes ? Base64URL.encode(Data(SHA256.hash(data: id))) : Base64URL.encode(id)
    }

    /// A new passkey for an account, with a fresh key and a random 32-byte ID.
    public static func create(
        rpId: String,
        userHandle: Data,
        userName: String,
        userDisplayName: String,
        algorithm: CoseAlgorithm,
        now: Date = Date()
    ) throws(PasskeyError) -> Passkey {
        var generator = SystemRandomNumberGenerator()
        let id = Data((0..<newIDBytes).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
        let key = try PasskeyKey.generate(algorithm)
        let created = Date(timeIntervalSince1970: now.timeIntervalSince1970.rounded(.down))
        // gopass's member order, so a line made here reads like one made there.
        let json = JSONValue.object([
            .init(key: "v", value: .number(String(schemaVersion))),
            .init(key: "rpId", value: .string(rpId)),
            .init(key: "userName", value: .string(userName)),
            .init(key: "userDisplayName", value: .string(userDisplayName)),
            .init(key: "userHandle", value: .string(Base64URL.encode(userHandle))),
            .init(key: "credentialId", value: .string(Base64URL.encode(id))),
            .init(key: "key", value: .string(Base64URL.encode(key.pkcs8()))),
            .init(key: signCountKey, value: .number("0")),
            .init(key: "coseAlg", value: .number(String(algorithm.rawValue))),
            .init(key: "backupEligible", value: .bool(true)),
            .init(key: "backupState", value: .bool(true)),
            .init(key: "creationDate", value: .string(created.formatted(.iso8601))),
        ])
        let passkey = Passkey(
            id: id, rpId: rpId, userHandle: userHandle, userName: userName, userDisplayName: userDisplayName,
            key: key, signCount: 0, backupEligible: true, backupState: true, created: created, json: json)
        try passkey.validate()
        return passkey
    }

    /// Reads one line's JSON; throws when gopass would refuse it too.
    public static func decode(_ line: String) throws(PasskeyError) -> Passkey {
        let json: JSONValue
        do {
            json = try JSONValue.parse(line.trimmingCharacters(in: .whitespaces))
        } catch {
            throw PasskeyError("invalid passkey: \(error)")
        }
        guard case .object = json else { throw PasskeyError("invalid passkey: not a JSON object") }

        func string(_ name: String) throws(PasskeyError) -> String? {
            switch json[member: name] {
            case nil, .null?: return nil
            case .string(let value)?: return value
            default: throw PasskeyError("invalid passkey: \(name) is not a string")
            }
        }
        func bytes(_ name: String) throws(PasskeyError) -> Data {
            try string(name).map { text throws(PasskeyError) in try Base64URL.decode(text) } ?? Data()
        }
        func bool(_ name: String) throws(PasskeyError) -> Bool? {
            switch json[member: name] {
            case nil, .null?: return nil
            case .bool(let value)?: return value
            default: throw PasskeyError("invalid passkey: \(name)")
            }
        }
        func integer(_ name: String) -> Int64? {
            guard case .number(let text)? = json[member: name] else { return nil }
            return Int64(text)
        }

        let version = integer("v")
        guard version == Int64(schemaVersion) else {
            throw PasskeyError("unsupported schema version \(version.map(String.init) ?? "none")")
        }
        let key = try PasskeyKey.parse(pkcs8: try bytes("key"))
        let algorithm = integer("coseAlg") ?? 0
        if algorithm != 0 && algorithm != Int64(key.algorithm.rawValue) {
            throw PasskeyError("algorithm \(algorithm) does not match the \(key.algorithm.name) key")
        }
        let signCount = integer(signCountKey) ?? 0
        guard (0...maxSignCount).contains(signCount) else { throw PasskeyError("invalid signature counter") }
        var created: Date?
        if let text = try string("creationDate"), !text.isEmpty {
            created = parseDate(text)
            if created == nil { throw PasskeyError("invalid creation date") }
        }
        let passkey = Passkey(
            id: try bytes("credentialId"), rpId: try string("rpId") ?? "", userHandle: try bytes("userHandle"),
            userName: try string("userName") ?? "", userDisplayName: try string("userDisplayName") ?? "",
            key: key, signCount: signCount, backupEligible: try bool("backupEligible") ?? true,
            backupState: try bool("backupState") ?? true, created: created, json: json)
        try passkey.validate()
        return passkey
    }

    /// RFC 3339, with or without fractional seconds, as Go writes and reads it.
    private static func parseDate(_ text: String) -> Date? {
        (try? Date(text, strategy: .iso8601))
            ?? (try? Date(text, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)))
    }

    private func validate() throws(PasskeyError) {
        if id.isEmpty || id.count > Self.maxIDBytes {
            throw PasskeyError("credential ID must have 1 to \(Self.maxIDBytes) bytes")
        }
        if RpIds.canonical(rpId) != rpId {
            throw PasskeyError("RP ID \"\(rpId)\" is not a domain in its canonical form")
        }
        if userHandle.isEmpty || userHandle.count > Self.maxUserHandleBytes {
            throw PasskeyError("user handle must have 1 to \(Self.maxUserHandleBytes) bytes")
        }
    }
}

extension Passkey: CustomStringConvertible {
    /// Never the key: only who the passkey is for.
    public var description: String { "Passkey(\(label) at \(rpId), \(Base64URL.encode(id)))" }
}
