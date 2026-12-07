import Foundation

/// The gopass CLI, run as a child process. It is the only way this package
/// reads or writes a secret: GPG, the recipients, git and the push are all
/// gopass's, so an entry written here is the one gopass would write, and the
/// store's history reads the same whichever device made the change.
public struct Gopass: Sendable {
    /// Where gopass is looked for when the settings name no path: Homebrew's
    /// folders first, since an app opened from Finder has no Homebrew on `PATH`.
    public static let searchPaths = ["/opt/homebrew/bin", "/usr/local/bin"]

    /// gopass's exit code for an entry that is not in the store.
    static let exitNotFound: Int32 = 11

    /// How long the pipes may stay open after gopass exits.
    private static let drainTime: TimeInterval = 2

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case notInstalled
        case notFound(String)
        case failed(status: Int32, message: String)
        case timedOut

        public var description: String {
            switch self {
            case .notInstalled: "gopass was not found; set its path in the settings"
            case .notFound(let name): "\(name) is not in the password store"
            case .failed(let status, let message): "gopass failed (\(status)): \(message)"
            case .timedOut: "gopass did not answer in time"
            }
        }
    }

    public let executable: URL
    /// Added to the inherited environment: tests point gopass at a throwaway store with it.
    public let extraEnvironment: [String: String]
    /// Long enough for a person to type a passphrase into pinentry.
    public let timeout: TimeInterval

    public init(executable: URL, extraEnvironment: [String: String] = [:], timeout: TimeInterval = 120) {
        self.executable = executable
        self.extraEnvironment = extraEnvironment
        self.timeout = timeout
    }

    /// The gopass at [configured], else the first one in Homebrew's folders or on `PATH`.
    public static func locate(
        configured: String?, environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws(Failure) -> Gopass {
        let path = environment["PATH"].map { $0.split(separator: ":").map(String.init) } ?? []
        let candidates =
            if let configured, !configured.isEmpty {
                [Settings.expandingTilde(configured, environment: environment)]
            } else {
                (searchPaths + path).map { $0 + "/gopass" }
            }
        guard let found = candidates.first(where: FileManager.default.isExecutableFile(atPath:)) else {
            throw .notInstalled
        }
        return Gopass(executable: URL(fileURLWithPath: found))
    }

    /// The first line of [name]: its password.
    public func password(_ name: String) throws(Failure) -> String {
        var text = try decrypt(["show", "--password", "--nofuzzysearch", "--", name], name: name)
        if text.hasSuffix("\n") { text.removeLast() }
        return text
    }

    /// The whole decrypted text of [name], exactly as stored; nil when there is no such entry.
    public func entry(_ name: String) throws(Failure) -> String? {
        do {
            return try decrypt(["show", "--noparsing", "--unsafe", "--nofuzzysearch", "--", name], name: name)
        } catch .notFound {
            return nil
        }
    }

    /// Stores [text] as [name] and commits it with [message]; gopass encrypts
    /// for the recipients of the entry's folder, commits and pushes.
    public func write(_ name: String, text: String, message: String) throws(Failure) {
        let result = try run(["insert", "--force", "--commit-message", message, "--", name], input: Data(text.utf8))
        guard result.status == 0 else { throw .failed(status: result.status, message: result.stderr) }
    }

    /// The root store's folder, as gopass's own config names it.
    public func storePath() throws(Failure) -> String {
        let result = try run(["config", "mounts.path"], input: nil)
        guard result.status == 0 else { throw .failed(status: result.status, message: result.stderr) }
        return Settings.expandingTilde(result.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private func decrypt(_ arguments: [String], name: String) throws(Failure) -> String {
        let result = try run(arguments, input: nil)
        if result.status == Self.exitNotFound { throw .notFound(name) }
        guard result.status == 0 else { throw .failed(status: result.status, message: result.stderr) }
        return result.stdout
    }

    struct Output {
        let status: Int32
        let stdout: String
        let stderr: String
    }

    /// Runs gopass to the end: both pipes are read as they fill and to EOF,
    /// stdin is written without SIGPIPE, and a run past [timeout] is ended
    /// with SIGTERM, then SIGKILL.
    func run(_ arguments: [String], input: Data?) throws(Failure) -> Output {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        process.environment = environment()
        let stdout = Pipe()
        let stderr = Pipe()
        let stdin = Pipe()
        process.standardOutput = stdout
        process.standardError = stderr
        process.standardInput = input == nil ? FileHandle.nullDevice : stdin
        do {
            try process.run()
        } catch {
            throw .failed(status: -1, message: error.localizedDescription)
        }

        let group = DispatchGroup()
        let collected = Collected()
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            collected.output = stdout.fileHandleForReading.readDataToEndOfFile()
        }
        DispatchQueue.global(qos: .userInitiated).async(group: group) {
            collected.errors = stderr.fileHandleForReading.readDataToEndOfFile()
        }
        if let input {
            let handle = stdin.fileHandleForWriting
            _ = fcntl(handle.fileDescriptor, F_SETNOSIGPIPE, 1)
            DispatchQueue.global(qos: .userInitiated).async {
                try? handle.write(contentsOf: input)
                try? handle.close()
            }
        }
        let pid = process.processIdentifier
        let watchdog = DispatchWorkItem {
            collected.timedOut = true
            kill(pid, SIGTERM)
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { if !collected.finished { kill(pid, SIGKILL) } }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)

        process.waitUntilExit()
        collected.finished = true
        watchdog.cancel()
        // Read to EOF, not to the exit: the last chunk comes after it. A
        // child gopass left behind (a pinentry) may hold the pipes open, so
        // the wait for EOF is bounded.
        let drained = group.wait(timeout: .now() + Self.drainTime) == .success
        if collected.timedOut || !drained { throw .timedOut }
        return Output(
            status: process.terminationStatus,
            stdout: String(decoding: collected.output, as: UTF8.self),
            stderr: String(decoding: collected.errors, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// The inherited environment, with gopass's own folder and Homebrew's on
    /// `PATH` so that gopass finds `gpg` and `git` when launchd started us.
    private func environment() -> [String: String] {
        var environment = ProcessInfo.processInfo.environment
        let folders = [executable.deletingLastPathComponent().path] + Self.searchPaths
        environment["PATH"] = (folders + [environment["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin"]).joined(
            separator: ":")
        environment.merge(extraEnvironment) { _, new in new }
        return environment
    }
}

/// What the reader threads hand back to the caller, behind a lock.
private final class Collected: @unchecked Sendable {
    private let lock = NSLock()
    private var _output = Data()
    private var _errors = Data()
    private var _timedOut = false
    private var _finished = false

    var output: Data {
        get { lock.withLock { _output } }
        set { lock.withLock { _output = newValue } }
    }

    var errors: Data {
        get { lock.withLock { _errors } }
        set { lock.withLock { _errors = newValue } }
    }

    var timedOut: Bool {
        get { lock.withLock { _timedOut } }
        set { lock.withLock { _timedOut = newValue } }
    }

    var finished: Bool {
        get { lock.withLock { _finished } }
        set { lock.withLock { _finished = newValue } }
    }
}
