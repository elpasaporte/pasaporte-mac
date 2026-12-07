import CryptoKit
import Foundation

/// The authenticator side of WebAuthn's two ceremonies, in the shape macOS
/// asks a credential provider for them: the system builds and hashes the
/// client data, and wants back the authenticator data, the signature and the
/// attestation object. The bytes are the ones gopass's `pkg/passkey` makes:
/// the same AAGUID, flags and `none` attestation.
public enum WebAuthn {
    /// gopass's AAGUID, so a site sees one authenticator whichever device registered.
    public static let aaguid = Data([
        0x87, 0x76, 0x3d, 0x3e, 0xd8, 0x5f, 0x41, 0xd2, 0x8c, 0x6f, 0xbd, 0x10, 0x70, 0x1e, 0xcc, 0x95,
    ])

    private static let flagUP: UInt8 = 0x01
    private static let flagUV: UInt8 = 0x04
    private static let flagBE: UInt8 = 0x08
    private static let flagBS: UInt8 = 0x10
    private static let flagAT: UInt8 = 0x40

    /// The algorithm for a new passkey: the site's first choice among the ones
    /// gopass supports, ES256 when it names none, as gopass chooses.
    public static func algorithm(for supported: [Int]) throws(PasskeyError) -> CoseAlgorithm {
        if supported.isEmpty { return .es256 }
        guard let found = supported.lazy.compactMap(CoseAlgorithm.init(rawValue:)).first else {
            throw PasskeyError("none of the requested algorithms is supported")
        }
        return found
    }

    /// A new passkey and what the system needs to register it.
    public struct Registration: Sendable {
        public let passkey: Passkey
        public let attestationObject: Data
    }

    /// Makes a passkey for an account at [rpId]. [verified] says the user was
    /// verified (Touch ID or the login password) in this ceremony; presence
    /// is given by choosing the credential in the system's sheet.
    public static func register(
        rpId: String,
        userHandle: Data,
        userName: String,
        userDisplayName: String,
        supportedAlgorithms: [Int],
        verified: Bool,
        verificationRequired: Bool
    ) throws(PasskeyError) -> Registration {
        if verificationRequired && !verified { throw PasskeyError("the site requires user verification") }
        guard userHandle.count <= Passkey.maxUserHandleBytes else {
            throw PasskeyError("user handle must have 1 to \(Passkey.maxUserHandleBytes) bytes")
        }
        let passkey = try Passkey.create(
            rpId: rpId, userHandle: userHandle, userName: userName, userDisplayName: userDisplayName,
            algorithm: try algorithm(for: supportedAlgorithms))
        let authData = attestedAuthData(passkey, verified: verified)
        return Registration(passkey: passkey, attestationObject: attestationObject(authData))
    }

    /// What the system needs to answer a sign-in.
    public struct Assertion: Sendable {
        public let credentialID: Data
        public let userHandle: Data
        public let authenticatorData: Data
        public let signature: Data
    }

    /// The assertion of [passkey] over [clientDataHash]. The caller has
    /// checked that the passkey belongs to the request's RP ID, and has
    /// advanced and stored a counting passkey's counter before.
    public static func assert(
        _ passkey: Passkey,
        clientDataHash: Data,
        verified: Bool,
        verificationRequired: Bool
    ) throws(PasskeyError) -> Assertion {
        if verificationRequired && !verified { throw PasskeyError("the site requires user verification") }
        let authData = authenticatorData(passkey, verified: verified, attested: nil)
        return Assertion(
            credentialID: passkey.id, userHandle: passkey.userHandle, authenticatorData: authData,
            signature: try passkey.key.sign(authData + clientDataHash))
    }

    /// The passkey of [lines] to answer with: one the site allows, for the
    /// right RP ID, the newest when several qualify. Nil when none.
    public static func choose(_ lines: [PasskeyLines.Line], rpId: String, allowed: [Data]) -> PasskeyLines.Line? {
        lines
            .filter { $0.passkey.rpId == rpId }
            .filter { line in allowed.isEmpty || allowed.contains(line.passkey.id) }
            .max { ($0.passkey.created ?? .distantPast) < ($1.passkey.created ?? .distantPast) }
    }

    /// Whether one of [passkeys] is one the site listed as already registered.
    public static func isExcluded(_ excluded: [Data], _ passkeys: [Passkey]) -> Bool {
        passkeys.contains { excluded.contains($0.id) }
    }

    /// The authenticator data of a registration: with the AAGUID, the ID and the public key.
    static func attestedAuthData(_ passkey: Passkey, verified: Bool) -> Data {
        let attested =
            aaguid + CBOR.bigEndian(UInt64(passkey.id.count), size: 2) + passkey.id + passkey.key.coseKey()
        return authenticatorData(passkey, verified: verified, attested: attested)
    }

    /// The `none` attestation object gopass makes: nothing is signed.
    static func attestationObject(_ authData: Data) -> Data {
        CBOR.map([
            (CBOR.text("fmt"), CBOR.text("none")),
            (CBOR.text("attStmt"), CBOR.map([])),
            (CBOR.text("authData"), CBOR.bytes(authData)),
        ])
    }

    static func authenticatorData(_ passkey: Passkey, verified: Bool, attested: Data?) -> Data {
        var flags = flagUP
        if verified { flags |= flagUV }
        if passkey.backupEligible {
            flags |= flagBE
            if passkey.backupState { flags |= flagBS }
        }
        if attested != nil { flags |= flagAT }
        return Data(SHA256.hash(data: Data(passkey.rpId.utf8))) + Data([flags])
            + CBOR.bigEndian(UInt64(passkey.signCount), size: 4) + (attested ?? Data())
    }
}
