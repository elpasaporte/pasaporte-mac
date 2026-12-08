import CryptoKit
import Foundation
import Testing

@testable import PasaporteCore

struct PasskeyTests {
    private func create(_ algorithm: CoseAlgorithm = .es256, user: String = "alice") throws -> Passkey {
        try Passkey.create(
            rpId: "example.com", userHandle: Data("handle".utf8), userName: user, userDisplayName: "Alice",
            algorithm: algorithm, now: Date(timeIntervalSince1970: 1_800_000_000.75))
    }

    @Test func aNewPasskeyIsWrittenWithGopassMembersInGopassOrder() throws {
        let passkey = try create()
        let json = try JSONValue.parse(passkey.encode())
        guard case .object(let members) = json else { Issue.record("not an object"); return }
        #expect(
            members.map(\.key) == [
                "v", "rpId", "userName", "userDisplayName", "userHandle", "credentialId", "key", "signCount",
                "coseAlg", "backupEligible", "backupState", "creationDate",
            ])
        #expect(json[member: "creationDate"] == .string("2027-01-15T08:00:00Z"))
        #expect(json[member: "coseAlg"] == .number("-7"))
        #expect(passkey.id.count == 32)
    }

    @Test(arguments: CoseAlgorithm.allCases)
    func everyAlgorithmSurvivesEncodingAndSignsWhatItsPublicKeyVerifies(algorithm: CoseAlgorithm) throws {
        let passkey = try create(algorithm)
        let read = try Passkey.decode(passkey.encode())
        #expect(read.key.algorithm == algorithm)
        #expect(read.key.pkcs8() == passkey.key.pkcs8())
        #expect(read.encode() == passkey.encode())
        let data = Data("to be signed".utf8)
        #expect(verifies(read, data, try read.key.sign(data)))
    }

    @Test func membersGopassMayAddLaterAreKeptWhenTheCounterMoves() throws {
        let line =
            try create().encode().replacingOccurrences(of: "\"signCount\":0", with: "\"signCount\":7")
            .dropLast() + ",\"future\":{\"x\":[1,2.5e3,null]}}"
        let passkey = try Passkey.decode(String(line))
        #expect(passkey.counting)
        let advanced = try passkey.advanced()
        #expect(advanced.signCount == 8)
        #expect(advanced.encode() == String(line).replacingOccurrences(of: "\"signCount\":7", with: "\"signCount\":8"))
    }

    @Test func aSyncedPasskeyDoesNotCount() throws {
        let passkey = try create()
        #expect(!passkey.counting)
        #expect(try passkey.advanced().encode() == passkey.encode())
        #expect(WebAuthn.authenticatorData(passkey, verified: true, attested: nil).suffix(4) == Data([0, 0, 0, 0]))
    }

    @Test func linesGopassWouldRefuseAreRefused() throws {
        let good = try create().encode()
        let bad = [
            good.replacingOccurrences(of: "\"v\":1", with: "\"v\":2"),
            good.replacingOccurrences(of: "\"coseAlg\":-7", with: "\"coseAlg\":-8"),
            good.replacingOccurrences(of: "\"rpId\":\"example.com\"", with: "\"rpId\":\"Example.com\""),
            good.replacing(/"userHandle":"[^"]*"/, with: "\"userHandle\":\"\""),
            good.replacingOccurrences(of: "\"signCount\":0", with: "\"signCount\":-1"),
            good.replacingOccurrences(of: "\"backupState\":true", with: "\"backupState\":\"yes\""),
            "not json",
            "[1]",
        ]
        for line in bad {
            #expect(throws: PasskeyError.self, "\(line)") { try Passkey.decode(line) }
        }
    }

    @Test func memberNamesMatchInAnyCaseAsInGo() throws {
        let line = try create().encode().replacingOccurrences(of: "\"userName\"", with: "\"USERNAME\"")
        #expect(try Passkey.decode(line).userName == "alice")
    }

    @Test func theAccountNameIsSanitizedAsGopassDoes() throws {
        #expect(try create(user: "../a/b:c").accountName == "_a_b_c")
        let anonymous = try Passkey.create(
            rpId: "example.com", userHandle: Data("h".utf8), userName: " ", userDisplayName: "", algorithm: .edDSA)
        #expect(anonymous.accountName == Base64URL.encode(anonymous.id))
    }

    @Test func aRegistrationCarriesGopassFlagsAndTheCoseKey() throws {
        let registration = try WebAuthn.register(
            rpId: "example.com", userHandle: Data("h".utf8), userName: "alice", userDisplayName: "",
            supportedAlgorithms: [-257, -7], verified: true, verificationRequired: true)
        #expect(registration.passkey.key.algorithm == .rs256)
        let authData = WebAuthn.attestedAuthData(registration.passkey, verified: true)
        // UP, UV, BE, BS and AT.
        #expect(authData[32] == 0x5d)
        #expect(authData[37..<53] == WebAuthn.aaguid)
        // A map of three: "fmt": "none" first, keys in canonical order.
        #expect(
            registration.attestationObject.starts(
                with: Data([0xa3, 0x63]) + Data("fmt".utf8) + Data([0x64]) + Data("none".utf8)))
    }

    @Test func verificationTheSiteRequiresIsNotClaimed() throws {
        #expect(throws: PasskeyError.self) {
            try WebAuthn.assert(
                try create(), clientDataHash: Data(count: 32), verified: false, verificationRequired: true)
        }
        let unverified = try WebAuthn.assert(
            try create(), clientDataHash: Data(count: 32), verified: false, verificationRequired: false)
        #expect(unverified.authenticatorData[32] & 0x04 == 0)
    }

    @Test func algorithmsFollowTheSiteFirstSupportedChoice() throws {
        #expect(try WebAuthn.algorithm(for: []) == .es256)
        #expect(try WebAuthn.algorithm(for: [-35, -8, -7]) == .edDSA)
        #expect(throws: PasskeyError.self) { try WebAuthn.algorithm(for: [-35]) }
    }

    @Test func theAllowedPasskeyIsChosenElseTheNewest() throws {
        let old = try Passkey.create(
            rpId: "example.com", userHandle: Data("h".utf8), userName: "old", userDisplayName: "", algorithm: .es256,
            now: Date(timeIntervalSince1970: 1000))
        let new = try Passkey.create(
            rpId: "example.com", userHandle: Data("h".utf8), userName: "new", userDisplayName: "", algorithm: .es256,
            now: Date(timeIntervalSince1970: 2000))
        let other = try Passkey.create(
            rpId: "other.com", userHandle: Data("h".utf8), userName: "x", userDisplayName: "", algorithm: .es256)
        let lines = [old, new, other].enumerated().map { PasskeyLines.Line(index: $0.offset + 1, passkey: $0.element) }
        #expect(WebAuthn.choose(lines, rpId: "example.com", allowed: [])?.passkey.userName == "new")
        #expect(WebAuthn.choose(lines, rpId: "example.com", allowed: [old.id])?.passkey.userName == "old")
        #expect(WebAuthn.choose(lines, rpId: "example.com", allowed: [other.id]) == nil)
        #expect(WebAuthn.isExcluded([new.id], [old, new]))
    }
}

struct PasskeyVerificationTests {
    @Test(arguments: [false, true])
    func aFailedOrCancelledCheckEndsTheCeremonyWhateverTheSiteAsked(required: Bool) {
        #expect(PasskeyVerification(succeeded: false, required: required) == nil)
    }

    @Test(arguments: [false, true])
    func aPassedCheckIsReportedWithTheSitesPreference(required: Bool) throws {
        let verification = try #require(PasskeyVerification(succeeded: true, required: required))
        #expect(verification.verified)
        #expect(verification.required == required)
    }
}

struct VerificationGraceTests {
    @Test func aFillIsCheckedFirstAndAgainOnceTheGraceIsOver() {
        let start = Date(timeIntervalSince1970: 1_000_000)
        var grace = VerificationGrace(duration: 60)
        #expect(grace.needsCheck(at: start))
        grace.record(at: start)
        #expect(!grace.needsCheck(at: start))
        #expect(!grace.needsCheck(at: start.addingTimeInterval(59)))
        #expect(grace.needsCheck(at: start.addingTimeInterval(60)))
        // A clock that went back never extends the grace.
        #expect(grace.needsCheck(at: start.addingTimeInterval(-1)))
    }
}
