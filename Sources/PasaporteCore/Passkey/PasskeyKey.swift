import CryptoKit
import Foundation
import Security

/// The COSE algorithms gopass supports, by their COSE identifier.
public enum CoseAlgorithm: Int, Sendable, CaseIterable {
    case es256 = -7
    case edDSA = -8
    case rs256 = -257

    /// gopass's name for it: `ES256`, `EdDSA`, `RS256`.
    public var name: String {
        switch self {
        case .es256: "ES256"
        case .edDSA: "EdDSA"
        case .rs256: "RS256"
        }
    }
}

/// The private key of a passkey, as gopass stores it: a PKCS#8 structure for
/// an ECDSA P-256, Ed25519 or RSA (2048 bits or more) key. P-256 and Ed25519
/// sign with CryptoKit; RSA, which CryptoKit lacks, with the Security framework.
public struct PasskeyKey: Sendable {
    struct RSAKey: Sendable {
        /// The PKCS#1 `RSAPrivateKey`, kept as read so it is written back the same.
        let pkcs1: Data
        let modulus: Data
        let exponent: Data
    }

    enum Storage: Sendable {
        case p256(P256.Signing.PrivateKey)
        case ed25519(Curve25519.Signing.PrivateKey)
        case rsa(RSAKey)
    }

    let storage: Storage

    public var algorithm: CoseAlgorithm {
        switch storage {
        case .p256: .es256
        case .ed25519: .edDSA
        case .rsa: .rs256
        }
    }

    private static let rsaBits = 2048
    private static let coseKty: Int64 = 1
    private static let coseAlg: Int64 = 3
    private static let ktyOKP: Int64 = 1
    private static let ktyEC2: Int64 = 2
    private static let ktyRSA: Int64 = 3
    private static let crvP256: Int64 = 1
    private static let crvEd25519: Int64 = 6

    /// A new key. RSA keys have 2048 bits, as gopass makes them.
    public static func generate(_ algorithm: CoseAlgorithm) throws(PasskeyError) -> PasskeyKey {
        switch algorithm {
        case .es256: return PasskeyKey(storage: .p256(P256.Signing.PrivateKey()))
        case .edDSA: return PasskeyKey(storage: .ed25519(Curve25519.Signing.PrivateKey()))
        case .rs256:
            let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: rsaBits]
            var error: Unmanaged<CFError>?
            guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
                let pkcs1 = SecKeyCopyExternalRepresentation(key, &error) as Data?
            else { throw PasskeyError("failed to make an RSA key") }
            return PasskeyKey(storage: .rsa(try rsaKey(pkcs1)))
        }
    }

    /// Reads a PKCS#8 private key; refuses curves, sizes and types gopass would refuse.
    public static func parse(pkcs8: Data) throws(PasskeyError) -> PasskeyKey {
        let parts: [DER.Element]
        let algorithm: [DER.Element]
        do {
            parts = try DER.parse(pkcs8).children()
            guard parts.count >= 3, parts[0].tag == DER.tagInteger, parts[2].tag == DER.tagOctetString else {
                throw PasskeyError("not a PKCS#8 structure")
            }
            algorithm = try parts[1].children()
            guard !algorithm.isEmpty else { throw PasskeyError("not a PKCS#8 structure") }
        } catch {
            throw PasskeyError("failed to parse PKCS#8 private key: \(error)")
        }
        let privateKey = parts[2].content
        switch algorithm[0].encoded {
        case DER.OID.ecPublicKey:
            guard algorithm.count == 2, algorithm[1].encoded == DER.OID.secp256r1 else {
                throw PasskeyError("only the P-256 curve is supported for ECDSA")
            }
            let ec = try DER.parse(privateKey).children()
            guard ec.count >= 2, ec[1].tag == DER.tagOctetString, ec[1].content.count <= 32 else {
                throw PasskeyError("failed to parse the EC private key")
            }
            let scalar = Data(repeating: 0, count: 32 - ec[1].content.count) + ec[1].content
            do {
                return PasskeyKey(storage: .p256(try P256.Signing.PrivateKey(rawRepresentation: scalar)))
            } catch {
                throw PasskeyError("invalid P-256 private key")
            }
        case DER.OID.ed25519:
            let seed = try DER.parse(privateKey)
            guard seed.tag == DER.tagOctetString, seed.content.count == 32 else {
                throw PasskeyError("invalid Ed25519 private key")
            }
            do {
                return PasskeyKey(storage: .ed25519(try Curve25519.Signing.PrivateKey(rawRepresentation: seed.content)))
            } catch {
                throw PasskeyError("invalid Ed25519 private key")
            }
        case DER.OID.rsaEncryption:
            return PasskeyKey(storage: .rsa(try rsaKey(privateKey)))
        default:
            throw PasskeyError("unsupported key type")
        }
    }

    private static func rsaKey(_ pkcs1: Data) throws(PasskeyError) -> RSAKey {
        let fields = try DER.parse(pkcs1).children()
        guard fields.count >= 9 else { throw PasskeyError("failed to parse the RSA private key") }
        let modulus = try fields[1].unsignedInteger()
        let exponent = try fields[2].unsignedInteger()
        if bitLength(modulus) < rsaBits { throw PasskeyError("RSA keys need \(rsaBits) bits") }
        let odd = (exponent.last ?? 0) & 1 == 1
        if bitLength(exponent) > 31 || !odd || bitLength(exponent) < 2 {
            throw PasskeyError("invalid RSA public exponent")
        }
        return RSAKey(pkcs1: pkcs1, modulus: modulus, exponent: exponent)
    }

    private static func bitLength(_ unsigned: Data) -> Int {
        guard let first = unsigned.first(where: { $0 != 0 }) else { return 0 }
        let leading = unsigned.prefix { $0 == 0 }.count
        return (unsigned.count - leading) * 8 - first.leadingZeroBitCount
    }

    /// The PKCS#8 encoding, as stored in the `key` member, in the form Go's
    /// `x509.MarshalPKCS8PrivateKey` writes: no curve repeated inside an EC
    /// key, no public key beside an Ed25519 seed.
    public func pkcs8() -> Data {
        let version = DER.integer(Data())
        switch storage {
        case .p256(let key):
            let ec = DER.sequence([
                DER.integer(Data([1])),
                DER.octetString(key.rawRepresentation),
                DER.explicit(1, DER.bitString(key.publicKey.x963Representation)),
            ])
            return DER.sequence([
                version, DER.sequence([DER.OID.ecPublicKey, DER.OID.secp256r1]), DER.octetString(ec),
            ])
        case .ed25519(let key):
            return DER.sequence([
                version, DER.sequence([DER.OID.ed25519]), DER.octetString(DER.octetString(key.rawRepresentation)),
            ])
        case .rsa(let key):
            return DER.sequence([
                version, DER.sequence([DER.OID.rsaEncryption, DER.null]), DER.octetString(key.pkcs1),
            ])
        }
    }

    /// The public key as a DER SubjectPublicKeyInfo.
    public func publicKeyDER() -> Data {
        switch storage {
        case .p256(let key):
            return key.publicKey.derRepresentation
        case .ed25519(let key):
            return DER.sequence([DER.sequence([DER.OID.ed25519]), DER.bitString(key.publicKey.rawRepresentation)])
        case .rsa(let key):
            let rsaPublic = DER.sequence([DER.integer(key.modulus), DER.integer(key.exponent)])
            return DER.sequence([DER.sequence([DER.OID.rsaEncryption, DER.null]), DER.bitString(rsaPublic)])
        }
    }

    /// The public key as a COSE_Key, for the attested credential data.
    public func coseKey() -> Data {
        let (kty, alg) = (CBOR.int(Self.coseKty), CBOR.int(Self.coseAlg))
        let (p1, p2, p3) = (CBOR.int(-1), CBOR.int(-2), CBOR.int(-3))
        let algorithmID = CBOR.int(Int64(algorithm.rawValue))
        switch storage {
        case .p256(let key):
            let point = key.publicKey.rawRepresentation
            return CBOR.map([
                (kty, CBOR.int(Self.ktyEC2)), (alg, algorithmID), (p1, CBOR.int(Self.crvP256)),
                (p2, CBOR.bytes(point.prefix(32))), (p3, CBOR.bytes(point.suffix(32))),
            ])
        case .ed25519(let key):
            return CBOR.map([
                (kty, CBOR.int(Self.ktyOKP)), (alg, algorithmID), (p1, CBOR.int(Self.crvEd25519)),
                (p2, CBOR.bytes(key.publicKey.rawRepresentation)),
            ])
        case .rsa(let key):
            return CBOR.map([
                (kty, CBOR.int(Self.ktyRSA)), (alg, algorithmID),
                (p1, CBOR.bytes(key.modulus)), (p2, CBOR.bytes(key.exponent)),
            ])
        }
    }

    /// The assertion signature over [data]: ECDSA as DER, Ed25519 raw, RSA PKCS#1 v1.5, all with SHA-256.
    public func sign(_ data: Data) throws(PasskeyError) -> Data {
        switch storage {
        case .p256(let key):
            do {
                return try key.signature(for: data).derRepresentation
            } catch {
                throw PasskeyError("signing failed")
            }
        case .ed25519(let key):
            do {
                return try key.signature(for: data)
            } catch {
                throw PasskeyError("signing failed")
            }
        case .rsa(let key):
            let attributes: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            ]
            var error: Unmanaged<CFError>?
            guard let secKey = SecKeyCreateWithData(key.pkcs1 as CFData, attributes as CFDictionary, &error),
                let signature = SecKeyCreateSignature(
                    secKey, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, &error) as Data?
            else { throw PasskeyError("signing failed") }
            return signature
        }
    }
}
