import CryptoKit
import Foundation
import Testing

@testable import PasaporteCore

/// A throwaway store run by `fake-gopass`, a shell stand-in for gopass over
/// plain text files: no key, no GPG, nothing real.
struct FakeStore {
    let root: URL
    let log: URL
    let vault: Vault

    init(extra: [String: String] = [:], timeout: TimeInterval = 30) throws {
        let folder = try temporaryDirectory()
        root = folder.appending(path: "store")
        log = folder.appending(path: "log")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let script = folder.appending(path: "gopass")
        let source = Bundle.module.url(forResource: "fake-gopass", withExtension: nil, subdirectory: "Resources")!
        try FileManager.default.copyItem(at: source, to: script)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        let environment = ["FAKE_STORE": root.path, "FAKE_LOG": log.path].merging(extra) { _, new in new }
        vault = Vault(
            store: PasswordStore(root: root),
            gopass: Gopass(executable: script, extraEnvironment: environment, timeout: timeout))
    }

    func put(_ name: String, _ text: String) throws {
        let url = root.appending(path: name + ".gpg")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: url, atomically: true, encoding: .utf8)
    }

    func text(_ name: String) throws -> String {
        try String(contentsOf: root.appending(path: name + ".gpg"), encoding: .utf8)
    }

    func runs() throws -> [String] {
        try String(contentsOf: log, encoding: .utf8).split(separator: "\n").map(String.init)
    }
}

struct GopassTests {
    @Test func readsAPasswordAndAWholeEntryExactly() throws {
        let fake = try FakeStore()
        try fake.put("web/example.com/-alice", "hunter2\nlogin: alice\n")
        #expect(try fake.vault.gopass.password("web/example.com/-alice") == "hunter2")
        #expect(try fake.vault.gopass.entry("web/example.com/-alice") == "hunter2\nlogin: alice\n")
        #expect(try fake.vault.gopass.entry("missing") == nil)
        #expect(throws: Gopass.Failure.notFound("missing")) { try fake.vault.gopass.password("missing") }
        // A name is always after `--`, so one that starts with a dash is not an option.
        #expect(try fake.runs().first == "show --password --nofuzzysearch -- web/example.com/-alice")
    }

    @Test func writesThroughStdinWithTheCommitMessage() throws {
        let fake = try FakeStore()
        try fake.vault.gopass.write("a/b", text: "pw\nline\n", message: "Save secret: a/b")
        #expect(try fake.text("a/b") == "pw\nline\n")
        #expect(try fake.runs() == ["insert --force --commit-message Save secret: a/b -- a/b"])
    }

    @Test func aFailureCarriesGopassMessage() throws {
        let fake = try FakeStore(extra: ["FAKE_FAIL": "no recipients"])
        #expect(throws: Gopass.Failure.failed(status: 1, message: "no recipients")) {
            try fake.vault.gopass.write("a", text: "x", message: "m")
        }
    }

    @Test func aRunPastItsTimeIsEnded() throws {
        let fake = try FakeStore(extra: ["FAKE_SLEEP": "60"], timeout: 0.3)
        let start = Date()
        #expect(throws: Gopass.Failure.timedOut) { try fake.vault.gopass.entry("a") }
        // Far below the fake's sleep: the run was ended, not waited out.
        #expect(Date().timeIntervalSince(start) < 30)
    }

    @Test func aRunIsEndedWhileGCDsSharedPoolIsBusy() throws {
        let fake = try FakeStore(extra: ["FAKE_SLEEP": "60"], timeout: 0.3)
        // More waiting work than GCD's shared pool has threads (five a CPU),
        // as on a CI runner with three CPUs: ending the run must not need one.
        let release = DispatchSemaphore(value: 0)
        let busy = ProcessInfo.processInfo.activeProcessorCount * 5 + 4
        for _ in 0..<busy { DispatchQueue.global().async { release.wait() } }
        defer { for _ in 0..<busy { release.signal() } }
        let start = Date()
        #expect(throws: Gopass.Failure.timedOut) { try fake.vault.gopass.entry("a") }
        #expect(Date().timeIntervalSince(start) < 30)
    }

    @Test func aRunPastItsTimeEndsTheProcessesGopassStarted() throws {
        let pidFile = try temporaryDirectory().appending(path: "child")
        // Time for the fake to start its child and write its PID, under the load of the other tests.
        let fake = try FakeStore(extra: ["FAKE_SLEEP": "60", "FAKE_CHILD": pidFile.path], timeout: 1)
        #expect(throws: Gopass.Failure.timedOut) { try fake.vault.gopass.entry("a") }
        let child = try #require(
            pid_t(try String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)))
        let deadline = Date().addingTimeInterval(5)
        while kill(child, 0) == 0 && Date() < deadline { usleep(50_000) }
        #expect(kill(child, 0) == -1 && errno == ESRCH)
    }

    @Test func anExitStatusReadsAsAShellReportsIt() {
        #expect(Gopass.exitCode(11 << 8) == 11)
        #expect(Gopass.exitCode(SIGTERM) == 128 + SIGTERM)
    }

    @Test func theStoreFolderComesFromGopassConfig() throws {
        let fake = try FakeStore()
        #expect(try fake.vault.gopass.storePath() == fake.root.path)
    }

    @Test func theConfiguredBinaryIsUsedAndAMissingOneSaidPlainly() throws {
        let fake = try FakeStore()
        let path = fake.vault.gopass.executable.path
        #expect(try Gopass.locate(configured: path).executable.path == path)
        #expect(throws: Gopass.Failure.notInstalled) { try Gopass.locate(configured: "/nonexistent/gopass") }
    }

    @Test func onlyAbsolutePathsAreTried() throws {
        let fake = try FakeStore()
        let executable = fake.vault.gopass.executable.path
        // The fake gopass, named relative to the current folder: it exists,
        // but a relative path depends on where the agent runs, so it is refused.
        let depth = FileManager.default.currentDirectoryPath.split(separator: "/").count
        let relative = String(repeating: "../", count: depth) + executable.dropFirst()
        #expect(FileManager.default.isExecutableFile(atPath: relative))
        #expect(throws: Gopass.Failure.notInstalled) { try Gopass.locate(configured: relative, environment: [:]) }
        let folder = String(relative.dropLast("/gopass".count))
        // Homebrew's folders are left out: a real gopass there would be found instead.
        #expect(throws: Gopass.Failure.notInstalled) {
            try Gopass.locate(configured: nil, environment: ["PATH": folder], searchPaths: [])
        }
    }
}

struct VaultTests {
    private let hash = Data(SHA256.hash(data: Data("client data".utf8)))

    private func registration(_ user: String = "alice", excluded: [Data] = []) -> RegistrationRequest {
        RegistrationRequest(
            rpId: "example.com", userName: user, userDisplayName: "", userHandle: Data("handle-\(user)".utf8),
            supportedAlgorithms: [-7], excluded: excluded, verified: true, verificationRequired: true)
    }

    @Test func aRegisteredPasskeySignsInAndIsListed() throws {
        let fake = try FakeStore()
        let registered = try fake.vault.register(registration())
        #expect(registered.identity.record == "passkeys/example.com/alice")
        #expect(try fake.text(registered.identity.record).hasPrefix("\npasskey: {\"v\":1,"))
        #expect(try fake.runs().last?.contains("--commit-message Save secret: passkeys/example.com/alice") == true)

        let assertion = try fake.vault.assert(
            AssertionRequest(
                rpId: "example.com", clientDataHash: hash, allowed: [], verified: true, verificationRequired: false))
        #expect(assertion.credentialID == registered.credentialID)
        #expect(assertion.userHandle == Data("handle-alice".utf8))
        let passkey = try #require(PasskeyLines.read(try fake.text(registered.identity.record)).lines.first?.passkey)
        #expect(verifies(passkey, assertion.authenticatorData + hash, assertion.signature))

        let identities = fake.vault.identities()
        #expect(identities.passkeys == [registered.identity])
        #expect(identities.passwords.isEmpty)
        #expect(try fake.vault.passkeys(for: "example.com").passkeys.map(\.userName) == ["alice"])
    }

    @Test func linesThatCannotBeReadAreReportedWithTheirEntry() throws {
        let fake = try FakeStore()
        let registered = try fake.vault.register(registration())
        let name = registered.identity.record
        try fake.put(name, try fake.text(name) + "passkey: nonsense\n")
        let expected = PasskeyLines.read(try fake.text(name)).errors.map { "\(name): \($0)" }
        #expect(expected.count == 1)
        #expect(expected.first?.hasPrefix("passkeys/example.com/alice: line 3: ") == true)
        let identities = fake.vault.identities()
        #expect(identities.passkeys == [registered.identity])
        #expect(identities.errors == expected)
        let site = try fake.vault.passkeys(for: "example.com")
        #expect(site.passkeys == [registered.identity])
        #expect(site.errors == expected)
    }

    @Test func aSecondPasskeyIsAppendedAndAnExcludedOneRefused() throws {
        let fake = try FakeStore()
        try fake.put("passkeys/example.com/alice", "old password\nurl: example.com\n")
        let first = try fake.vault.register(registration())
        #expect(try fake.text(first.identity.record).hasPrefix("old password\nurl: example.com\npasskey: "))
        #expect(throws: VaultError.excluded) { try fake.vault.register(registration(excluded: [first.credentialID])) }
        _ = try fake.vault.register(registration())
        #expect(PasskeyLines.read(try fake.text(first.identity.record)).lines.count == 2)
    }

    @Test func aCountingPasskeyIsAdvancedAndStoredBeforeItSigns() throws {
        let fake = try FakeStore()
        let passkey = try Passkey.create(
            rpId: "example.com", userHandle: Data("h".utf8), userName: "bob", userDisplayName: "", algorithm: .edDSA)
        let counting = passkey.encode().replacingOccurrences(of: "\"signCount\":0", with: "\"signCount\":41")
        try fake.put("passkeys/example.com/bob", "pw\npasskey: \(counting)\nnote: kept\n")
        let assertion = try fake.vault.assert(
            AssertionRequest(
                rpId: "example.com", clientDataHash: hash, allowed: [passkey.id], verified: false,
                verificationRequired: false))
        #expect(assertion.authenticatorData.suffix(4) == Data([0, 0, 0, 42]))
        let stored = try fake.text("passkeys/example.com/bob")
        // Only the counter moves; the creation time may also hold ":41".
        let advanced = counting.replacingOccurrences(of: "\"signCount\":41", with: "\"signCount\":42")
        #expect(stored == "pw\npasskey: \(advanced)\nnote: kept\n")
    }

    @Test func noPasskeyForASiteIsSaid() throws {
        let fake = try FakeStore()
        #expect(throws: VaultError.noPasskey("example.com")) {
            try fake.vault.assert(
                AssertionRequest(
                    rpId: "example.com", clientDataHash: hash, allowed: [], verified: true, verificationRequired: false)
            )
        }
    }

    @Test func passwordsAreListedByNameAndFilledFromGopass() throws {
        let fake = try FakeStore()
        try fake.put("web/github.com/alice", "s3cret\n")
        try fake.put("web/github.com/bob/password", "other\n")
        try fake.put("notes/todo", "not a login\n")
        #expect(
            fake.vault.identities().passwords == [
                PasswordIdentity(service: "github.com", user: "alice", record: "web/github.com/alice"),
                PasswordIdentity(service: "github.com", user: "bob", record: "web/github.com/bob/password"),
            ])
        #expect(fake.vault.candidates(for: [.web("https://gist.github.com/x"), .web("github.com")]).count == 2)
        #expect(try fake.vault.password(for: "web/github.com/alice") == "s3cret")
    }

    @Test func theAgentAnswersEveryRequestAndNeverThrows() throws {
        let fake = try FakeStore()
        try fake.put("web/github.com/alice", "s3cret\n")
        func ask(_ request: AgentRequest) throws -> AgentResponse {
            try Agent.decode(Agent.handle(try Agent.encode(request)) { _ throws(VaultError) in fake.vault })
        }
        guard case .password(let password) = try ask(.password(record: "web/github.com/alice")) else {
            Issue.record("expected a password")
            return
        }
        #expect(password == "s3cret")
        guard case .registration(let registered) = try ask(.register(registration())) else {
            Issue.record("expected a registration")
            return
        }
        guard case .failure(_, let excluded) = try ask(.register(registration(excluded: [registered.credentialID])))
        else {
            Issue.record("expected a failure")
            return
        }
        #expect(excluded)
        guard
            case .failure(let message, false) = try Agent.decode(
                Agent.handle(Data("{}".utf8)) { _ throws(VaultError) in fake.vault })
        else {
            Issue.record("expected a failure")
            return
        }
        #expect(message.hasPrefix("invalid request"))
        #expect(Agent.serviceName(appGroup: "TEAM.group") == "TEAM.group.agent")
    }

    @Test func aCallPastItsDeadlineRunsNoGopass() throws {
        let fake = try FakeStore()
        let late = try Agent.encode(.register(registration()), now: Date().addingTimeInterval(-Agent.requestTime - 1))
        guard
            case .failure(let message, false) = try Agent.decode(
                Agent.handle(late) { _ throws(VaultError) in fake.vault })
        else {
            Issue.record("expected a failure")
            return
        }
        #expect(message == Gopass.Failure.late.description)
        #expect(!FileManager.default.fileExists(atPath: fake.log.path))
    }

    @Test func noWriteStartsTooCloseToTheDeadline() throws {
        let fake = try FakeStore()
        let vault = fake.vault.until(Date().addingTimeInterval(Vault.writeTime / 2))
        #expect(throws: VaultError.gopass(.late)) { try vault.register(registration()) }
        // The entry was read, but nothing was inserted.
        #expect(try fake.runs().allSatisfy { $0.hasPrefix("show ") })
        #expect(!FileManager.default.fileExists(atPath: fake.root.appending(path: "passkeys").path))
    }

    @Test func aRunEndsAtTheDeadlineBeforeItsTimeout() throws {
        let fake = try FakeStore(extra: ["FAKE_SLEEP": "60"])
        let start = Date()
        #expect(throws: Gopass.Failure.timedOut) {
            try fake.vault.gopass.until(start.addingTimeInterval(0.3)).entry("a")
        }
        // Far below the fake's sleep: the run was ended, not waited out.
        #expect(Date().timeIntervalSince(start) < 30)
        #expect(throws: Gopass.Failure.late) { try fake.vault.gopass.until(start).entry("a") }
    }
}

struct AgentReplyTests {
    @Test func anAnswerIsReturned() async throws {
        let answer: Int = try await Agent.waitForReply(timeout: 5) { done in done(.success(42)) }
        #expect(answer == 42)
    }

    @Test func noAnswerEndsInTimeAndALateOneIsDropped() async throws {
        // TimedOut and not the answer 1 shows that the timeout came first. No clock check:
        // on a busy runner the pool that resumes this test can be late by seconds.
        await #expect(throws: Agent.TimedOut.self) {
            let _: Int = try await Agent.waitForReply(timeout: 0.1) { done in
                DispatchQueue.global().asyncAfter(deadline: .now() + 1) { done(.success(1)) }
            }
        }
        // The late answer must not resume the continuation a second time.
        try await Task.sleep(for: .milliseconds(1200))
    }
}
