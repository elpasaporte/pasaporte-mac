import CryptoKit
import Foundation
import Security
import Testing

@testable import PasaporteCore

/// Against `gopass-1.17.6.json`, formato's vectors pinned at the commit in
/// `VECTORS_REF` (`just vectors` updates both): passkeys made by gopass's own
/// `pkg/passkey` v1.17.6 (test keys, made for that file), with the entries,
/// authenticator data, attestation objects and signatures gopass computed for
/// them. Reading those lines here must give the same bytes.
struct GopassInteropTests {
    static let fixtures: [String: [String: String]] = {
        let url = Bundle.module.url(forResource: "gopass-1.17.6", withExtension: "json", subdirectory: "Resources")!
        let data = try! Data(contentsOf: url)
        return try! JSONDecoder().decode([String: [String: String]].self, from: data)
    }()

    @Test(arguments: ["ES256", "EdDSA", "RS256"])
    func readsEveryGopassLineAndWritesItBackUnchanged(algorithm: String) throws {
        let fixture = try #require(Self.fixtures[algorithm])
        let line = try #require(fixture["line"])
        let passkey = try Passkey.decode(line)
        #expect(passkey.key.algorithm.name == algorithm)
        #expect(passkey.rpId == "example.com")
        #expect(passkey.userDisplayName == "Alice & Bob")
        #expect(passkey.encode() == line)
        // The key gopass wrote, as this side writes it: a new line reads like one of gopass's.
        let stored = try #require(line.firstMatch(of: /"key":"([^"]+)"/)).1
        #expect(Base64URL.encode(passkey.key.pkcs8()) == String(stored))
        #expect(hex(passkey.key.pkcs8()) == fixture["privateKey"])
    }

    @Test(arguments: ["ES256", "EdDSA", "RS256"])
    func readsAndWritesTheWholeEntryGopassStores(algorithm: String) throws {
        let fixture = try #require(Self.fixtures[algorithm])
        let secret = try #require(fixture["secret"])
        let read = PasskeyLines.read(secret)
        #expect(read.errors.isEmpty)
        let passkey = try #require(read.lines.first?.passkey)
        #expect(read.lines.count == 1)
        #expect(passkey.encode() == fixture["line"])
        // A new entry written here is the one gopass wrote.
        #expect(try PasskeyLines.append("", passkey) == secret)
    }

    @Test(arguments: ["ES256", "EdDSA", "RS256"])
    func storesARegistrationWhereAndAsGopassDoes(algorithm: String) throws {
        let fixture = try #require(Self.fixtures[algorithm])
        let passkey = try Passkey.decode(try #require(fixture["registrationLine"]))
        #expect(passkey.encode() == fixture["registrationLine"])
        #expect(
            PasskeyNames.secretName(rpId: passkey.rpId, account: passkey.accountName) == fixture["registrationEntry"])
        #expect(try PasskeyLines.append("", passkey) == fixture["registrationSecret"])
        // The attestation object gopass answered the site with is the one made here.
        let response = try #require(fixture["registrationResponse"])
        let attestation = try #require(response.firstMatch(of: /"attestationObject":"([^"]+)"/)).1
        let authData = WebAuthn.attestedAuthData(passkey, verified: true)
        #expect(try Base64URL.decode(String(attestation)) == WebAuthn.attestationObject(authData))
    }

    @Test(arguments: ["ES256", "EdDSA", "RS256"])
    func makesGopassAuthenticatorDataAndAttestationObject(algorithm: String) throws {
        let fixture = try #require(Self.fixtures[algorithm])
        let passkey = try Passkey.decode(try #require(fixture["line"]))
        let authData = WebAuthn.attestedAuthData(passkey, verified: true)
        #expect(hex(authData) == fixture["attestedAuthData"])
        #expect(hex(WebAuthn.attestationObject(authData)) == fixture["attestationObject"])
        #expect(hex(passkey.key.publicKeyDER()) == fixture["publicKey"])
    }

    @Test(arguments: ["ES256", "EdDSA", "RS256"])
    func signsAnAssertionGopassWouldMake(algorithm: String) throws {
        let fixture = try #require(Self.fixtures[algorithm])
        let passkey = try Passkey.decode(try #require(fixture["line"]))
        let clientDataHash = Data(SHA256.hash(data: Data(try #require(fixture["clientDataJSON"]).utf8)))
        let assertion = try WebAuthn.assert(
            passkey, clientDataHash: clientDataHash, verified: true, verificationRequired: false)
        #expect(hex(assertion.authenticatorData) == fixture["assertAuthData"])
        if passkey.key.algorithm == .rs256 {
            // RSA PKCS#1 v1.5 is deterministic: the very same bytes.
            #expect(hex(assertion.signature) == fixture["signature"])
        } else {
            // ECDSA, and CryptoKit's Ed25519, sign differently each time; both must verify.
            #expect(verifies(passkey, assertion.authenticatorData + clientDataHash, assertion.signature))
        }
        // gopass's own signature verifies against the key read here.
        let gopassSignature = try #require(fixture["signature"].flatMap(unhex))
        #expect(verifies(passkey, assertion.authenticatorData + clientDataHash, gopassSignature))
    }
}

/// Verifies a signature against a passkey's public key with the Security framework.
func verifies(_ passkey: Passkey, _ data: Data, _ signature: Data) -> Bool {
    switch passkey.key.storage {
    case .p256(let key):
        guard let parsed = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
        return key.publicKey.isValidSignature(parsed, for: data)
    case .ed25519(let key):
        return key.publicKey.isValidSignature(signature, for: data)
    case .rsa(let key):
        let publicKey = DER.sequence([DER.integer(key.modulus), DER.integer(key.exponent)])
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        guard let secKey = SecKeyCreateWithData(publicKey as CFData, attributes as CFDictionary, nil) else {
            return false
        }
        return SecKeyVerifySignature(
            secKey, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, signature as CFData, nil)
    }
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func unhex(_ text: String) -> Data? {
    var out = Data()
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        guard let byte = UInt8(text[index..<next], radix: 16) else { return nil }
        out.append(byte)
        index = next
    }
    return out
}
