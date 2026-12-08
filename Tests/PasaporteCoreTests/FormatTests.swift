import Foundation
import Testing

@testable import PasaporteCore

struct PasskeyLinesTests {
    private func passkey(_ user: String = "alice") throws -> Passkey {
        try Passkey.create(
            rpId: "example.com", userHandle: Data("handle".utf8), userName: user, userDisplayName: "",
            algorithm: .edDSA)
    }

    @Test func aNewEntryIsWhatGopassWritesAnEmptyPasswordLineAndThenThePasskey() throws {
        let p = try passkey()
        #expect(try PasskeyLines.append("", p) == "\npasskey: \(p.encode())\n")
    }

    @Test func addingToAnEntryKeepsEveryLineItHad() throws {
        let text = "hunter2\nlogin: alice\nnotes without a newline"
        let p = try passkey()
        let added = try PasskeyLines.append(text, p)
        #expect(added == "\(text)\npasskey: \(p.encode())\n")
        let read = PasskeyLines.read(added)
        #expect(read.lines.map(\.index) == [3])
        #expect(read.errors.isEmpty)
    }

    @Test func thePasswordLineIsNeverAPasskeyAndBrokenLinesAreReported() throws {
        let text = "passkey: {}\npasskey: nonsense\npasskey: \(try passkey().encode())\n"
        let read = PasskeyLines.read(text)
        #expect(read.lines.map(\.index) == [2])
        #expect(read.errors.count == 1)
        #expect(read.errors.first?.hasPrefix("line 2:") == true)
    }

    @Test func replacingALineTouchesOnlyThatLine() throws {
        let (a, b) = (try passkey("a"), try passkey("b"))
        let text = try PasskeyLines.append(try PasskeyLines.append("pw\nurl: x", a), a)
        let replaced = try PasskeyLines.replace(text, at: 3, with: b)
        #expect(replaced == "pw\nurl: x\npasskey: \(a.encode())\npasskey: \(b.encode())\n")
        #expect(throws: PasskeyError.self) { try PasskeyLines.replace(text, at: 1, with: b) }
    }

    @Test func aYAMLEntryGetsNoPasskey() throws {
        #expect(throws: PasskeyError.self) { try PasskeyLines.append("pw\n---\nuser: alice\n", try passkey()) }
        #expect(!PasskeyLines.isYAML("pw\n---\njust a line of text\n"))
    }
}

struct EncodingTests {
    @Test func base64URLHasNoPaddingAndReadsPadding() throws {
        #expect(Base64URL.encode(Data([0xfb, 0xff])) == "-_8")
        #expect(try Base64URL.decode("-_8") == Data([0xfb, 0xff]))
        #expect(try Base64URL.decode("-_8=") == Data([0xfb, 0xff]))
        for bad in ["+/8", "a", "ab\ncd"] {
            #expect(throws: PasskeyError.self) { try Base64URL.decode(bad) }
        }
    }

    @Test func cborIsCanonical() {
        #expect(CBOR.int(23) == Data([0x17]))
        #expect(CBOR.int(24) == Data([0x18, 0x18]))
        #expect(CBOR.int(-7) == Data([0x26]))
        #expect(CBOR.int(-257) == Data([0x39, 0x01, 0x00]))
        // Shorter keys first, then by bytes: 1, 3, -1, -2.
        let map = CBOR.map([(CBOR.int(-1), CBOR.int(0)), (CBOR.int(3), CBOR.int(0)), (CBOR.int(1), CBOR.int(0))])
        #expect(map == Data([0xa3, 0x01, 0x00, 0x03, 0x00, 0x20, 0x00]))
    }

    @Test func jsonKeepsOrderNumbersAndEscapes() throws {
        let text = #"{"b":1.50,"a":[true,null,"x\"\\é😀\u0001 &"],"c":{}}"#
        let value = try JSONValue.parse(text)
        #expect(value.encoded() == "{\"b\":1.50,\"a\":[true,null,\"x\\\"\\\\é😀\\u0001\\u2028&\"],\"c\":{}}")
        for bad in ["{", "{\"a\" 1}", "[1,]", "01", "\"\u{01}\"", "{} x", "nul"] {
            #expect(throws: PasskeyError.self, "\(bad)") { try JSONValue.parse(bad) }
        }
    }
}

struct RpIdsTests {
    @Test func domainsAreStoredInASCIIAndLowerCase() {
        #expect(RpIds.canonical("Example.COM") == "example.com")
        #expect(RpIds.canonical("xn--bcher-kva.example") == "xn--bcher-kva.example")
        #expect(RpIds.canonical("bücher.example") == nil)
        #expect(RpIds.canonical("192.168.0.1") == nil)
        #expect(RpIds.canonical("a..b") == nil)
        #expect(RpIds.canonical("") == nil)
        #expect(RpIds.canonical(String(repeating: "a", count: 64) + ".com") == nil)
    }
}

struct PasskeyNamesTests {
    @Test func passkeyEntriesAreFoundInAnyFolderNamedPasskeys() {
        #expect(PasskeyNames.rpId(of: "passkeys/Example.com/alice") == "example.com")
        #expect(PasskeyNames.rpId(of: "team/passkeys/example.com/alice") == "example.com")
        #expect(PasskeyNames.rpId(of: "passkeys/example.com") == nil)
        #expect(PasskeyNames.rpId(of: "web/example.com/alice") == nil)
        let items = ["team/passkeys/example.com/bob", "passkeys/example.com/alice", "passkeys/other.com/x"]
            .map { PasswordStore.Item(name: $0) }
        #expect(
            PasskeyNames.names(for: "example.com", in: items).map(\.name) == [
                "passkeys/example.com/alice", "team/passkeys/example.com/bob",
            ])
        #expect(PasskeyNames.secretName(rpId: "example.com", account: "alice") == "passkeys/example.com/alice")
    }

    @Test func namesAreSanitizedAsGopassDoes() {
        #expect(PasskeyNames.sanitize("a/b\\c:d") == "a_b_c_d")
        #expect(PasskeyNames.sanitize("  ..name.. ") == "name")
        #expect(PasskeyNames.sanitize("tab\there\u{200b}") == "tabhere")
        #expect(PasskeyNames.sanitize("con.txt") == "_con.txt")
        #expect(PasskeyNames.sanitize("COM1") == "_COM1")
        #expect(PasskeyNames.sanitize(String(repeating: "é", count: 60)).utf8.count == 100)
    }
}

struct SettingsTests {
    @Test func aChangeRewritesOnlyItsOwnLine() {
        let text = "# my settings\nstore = \"~/old\"\n\nunknown = 1\n"
        let updated = Settings.updating(text, key: "store", value: "/new \"path\"")
        #expect(updated == "# my settings\nstore = \"/new \\\"path\\\"\"\n\nunknown = 1\n")
        #expect(Settings.parse(updated) == Settings(store: "/new \"path\""))
        #expect(Settings.updating(updated, key: "gopass", value: "/bin/gopass").hasSuffix("gopass = \"/bin/gopass\"\n"))
        #expect(Settings.updating(text, key: "store", value: nil) == "# my settings\n\nunknown = 1\n")
        #expect(Settings.updating(text, key: "store", value: "~/old") == text)
    }

    @Test func theLineReadIsTheLineWrittenAndDuplicatesAreDropped() {
        let text = "store = \"/first\"\n# note\nstore = \"/last\"\n"
        #expect(Settings.parse(text).store == "/last")
        #expect(Settings.updating(text, key: "store", value: "/new") == "# note\nstore = \"/new\"\n")
        // Even an unchanged value drops the line that parse ignores.
        #expect(Settings.updating(text, key: "store", value: "/last") == "# note\nstore = \"/last\"\n")
        #expect(Settings.updating(text, key: "store", value: nil) == "# note\n")
    }

    @Test func savingKeepsCommentsAndFollowsTheXDGFolder() throws {
        let home = try temporaryDirectory()
        let url = Settings.defaultURL(environment: ["XDG_CONFIG_HOME": home.path])
        #expect(url.path == home.path + "/pasaporte/config")
        #expect(try Settings.load(from: url) == Settings())
        try Settings(store: "/s").save(to: url)
        try "# kept\n".appending(try String(contentsOf: url, encoding: .utf8)).write(
            to: url, atomically: true, encoding: .utf8)
        try Settings(store: "/s", gopass: "/g").save(to: url)
        #expect(try String(contentsOf: url, encoding: .utf8) == "# kept\nstore = \"/s\"\ngopass = \"/g\"\n")
        #expect(Settings.expandingTilde("~/x", environment: ["HOME": "/h"]) == "/h/x")
    }
}

/// A fresh folder under the system's temporary folder, real path.
func temporaryDirectory() throws -> URL {
    let url = FileManager.default.temporaryDirectory.appending(path: "pasaporte-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url.resolvingSymlinksInPath()
}
