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
    /// How long the group has after SIGTERM before SIGKILL.
    private static let killTime: TimeInterval = 2

    public enum Failure: Error, Equatable, CustomStringConvertible {
        case notInstalled
        case notFound(String)
        case failed(status: Int32, message: String)
        case timedOut
        /// The request's deadline passed first, so gopass was not run.
        case late

        public var description: String {
            switch self {
            case .notInstalled: "gopass was not found; set its path in the settings"
            case .notFound(let name): "\(name) is not in the password store"
            case .failed(let status, let message): "gopass failed (\(status)): \(message)"
            case .timedOut: "gopass did not answer in time"
            case .late: "the request ran out of time before gopass could run"
            }
        }
    }

    public let executable: URL
    /// Added to the inherited environment: tests point gopass at a throwaway store with it.
    public let extraEnvironment: [String: String]
    /// Long enough for a person to type a passphrase into pinentry.
    public static let defaultTimeout: TimeInterval = 120

    public let timeout: TimeInterval
    /// When the caller stops waiting: no run starts after it, and a run in
    /// progress is ended at it even before its `timeout`.
    public let deadline: Date

    public init(
        executable: URL, extraEnvironment: [String: String] = [:], timeout: TimeInterval = defaultTimeout,
        deadline: Date = .distantFuture
    ) {
        self.executable = executable
        self.extraEnvironment = extraEnvironment
        self.timeout = timeout
        self.deadline = deadline
    }

    /// This gopass, with every run ended by [deadline].
    public func until(_ deadline: Date) -> Gopass {
        Gopass(executable: executable, extraEnvironment: extraEnvironment, timeout: timeout, deadline: deadline)
    }

    /// The gopass at [configured], else the first one in [searchPaths] or
    /// on `PATH`. Only absolute paths count: a relative one would be read
    /// against whatever folder the agent happens to run in.
    public static func locate(
        configured: String?, environment: [String: String] = ProcessInfo.processInfo.environment,
        searchPaths: [String] = searchPaths
    ) throws(Failure) -> Gopass {
        let path = environment["PATH"].map { $0.split(separator: ":").map(String.init) } ?? []
        let candidates =
            if let configured, !configured.isEmpty {
                [Settings.expandingTilde(configured, environment: environment)]
            } else {
                (searchPaths + path).map { $0 + "/gopass" }
            }
        let absolute = candidates.filter { $0.hasPrefix("/") }
        guard let found = absolute.first(where: FileManager.default.isExecutableFile(atPath:)) else {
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
    /// stdin is written without SIGPIPE, and a run past [timeout] or
    /// [deadline] is ended; none starts once the deadline has passed.
    /// gopass leads a process group of its own, so the end reaches the `gpg`
    /// it started too: SIGTERM to the group, then SIGKILL.
    func run(_ arguments: [String], input: Data?) throws(Failure) -> Output {
        let limit = min(timeout, deadline.timeIntervalSinceNow)
        guard limit > 0 else { throw .late }
        let stdout = Pipe()
        let stderr = Pipe()
        let stdin = input.map { _ in Pipe() }
        let pid = try spawn(arguments, stdin: stdin, stdout: stdout, stderr: stderr)
        // The child holds its own copies; EOF comes only once ours are closed.
        try? stdout.fileHandleForWriting.close()
        try? stderr.fileHandleForWriting.close()
        try? stdin?.fileHandleForReading.close()

        // Blocking reads and writes get threads of their own, never GCD's
        // shared pool: with a few CPUs that pool runs out of threads, and
        // whatever waits in it waits for a pipe to close.
        let group = DispatchGroup()
        let collected = Collected()
        Self.detach(group) { collected.output = stdout.fileHandleForReading.readDataToEndOfFile() }
        Self.detach(group) { collected.errors = stderr.fileHandleForReading.readDataToEndOfFile() }
        if let input, let stdin {
            let handle = stdin.fileHandleForWriting
            _ = fcntl(handle.fileDescriptor, F_SETNOSIGPIPE, 1)
            Self.detach {
                try? handle.write(contentsOf: input)
                try? handle.close()
            }
        }
        let (status, timedOut) = Self.wait(for: pid, limit: limit)
        // Read to EOF, not to the exit: the last chunk comes after it. A
        // process of the group left behind may hold the pipes open, so the
        // wait for EOF is bounded.
        let drained = group.wait(timeout: .now() + Self.drainTime) == .success
        if timedOut || !drained { throw .timedOut }
        return Output(
            status: Self.exitCode(status),
            stdout: String(decoding: collected.output, as: UTF8.self),
            stderr: String(decoding: collected.errors, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    /// Waits on this thread for gopass to exit. Past [limit] it ends the
    /// group: SIGTERM, then SIGKILL [killTime] later, also when gopass itself
    /// has exited by then, so a `gpg` it left behind is ended too. The group's
    /// ID is gopass's PID, and it stays taken while any process of the group
    /// lives, so the SIGKILL reaches no stranger.
    private static func wait(for pid: pid_t, limit: TimeInterval) -> (status: Int32, timedOut: Bool) {
        let end = Date().addingTimeInterval(limit)
        var status: Int32 = 0
        var terminated: Date?
        var killed = false
        while true {
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid || (result == -1 && errno != EINTR) { break }
            let now = Date()
            if terminated == nil, now >= end {
                kill(-pid, SIGTERM)
                terminated = now
            } else if let terminated, !killed, now.timeIntervalSince(terminated) >= killTime {
                kill(-pid, SIGKILL)
                killed = true
            }
            usleep(10_000)
        }
        if let terminated, !killed {
            let delay = max(0, killTime - Date().timeIntervalSince(terminated))
            detach {
                Thread.sleep(forTimeInterval: delay)
                kill(-pid, SIGKILL)
            }
        }
        return (status, terminated != nil)
    }

    /// Runs [work] on a new thread, inside [group] when one is given.
    private static func detach(_ group: DispatchGroup? = nil, _ work: @escaping @Sendable () -> Void) {
        group?.enter()
        Thread.detachNewThread {
            work()
            group?.leave()
        }
    }

    /// Starts gopass as the leader of a new process group, with only the
    /// three pipes open and the signals at their defaults.
    private func spawn(_ arguments: [String], stdin: Pipe?, stdout: Pipe, stderr: Pipe) throws(Failure) -> pid_t {
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        if let stdin {
            posix_spawn_file_actions_adddup2(&actions, stdin.fileHandleForReading.fileDescriptor, STDIN_FILENO)
        } else {
            posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        }
        posix_spawn_file_actions_adddup2(&actions, stdout.fileHandleForWriting.fileDescriptor, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, stderr.fileHandleForWriting.fileDescriptor, STDERR_FILENO)

        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        posix_spawnattr_setflags(
            &attributes,
            Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        posix_spawnattr_setpgroup(&attributes, 0)
        var signals = sigset_t()
        sigemptyset(&signals)
        posix_spawnattr_setsigmask(&attributes, &signals)
        sigfillset(&signals)
        posix_spawnattr_setsigdefault(&attributes, &signals)

        let argv = [executable.path] + arguments
        let envp = environment().map { "\($0.key)=\($0.value)" }
        var pid: pid_t = 0
        let result = withCStrings(argv) { argv in
            withCStrings(envp) { envp in
                posix_spawn(&pid, executable.path, &actions, &attributes, argv, envp)
            }
        }
        guard result == 0 else { throw .failed(status: -1, message: String(cString: strerror(result))) }
        return pid
    }

    /// A `waitpid` status as a shell reports it: the exit code, or 128 plus the signal.
    static func exitCode(_ status: Int32) -> Int32 {
        let signal = status & 0x7f
        return signal == 0 ? (status >> 8) & 0xff : 128 + signal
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

    var output: Data {
        get { lock.withLock { _output } }
        set { lock.withLock { _output = newValue } }
    }

    var errors: Data {
        get { lock.withLock { _errors } }
        set { lock.withLock { _errors = newValue } }
    }
}

/// [strings] as a NULL-terminated array of C strings, for `posix_spawn`.
private func withCStrings<R>(_ strings: [String], _ body: (UnsafePointer<UnsafeMutablePointer<CChar>?>) -> R) -> R {
    let pointers = strings.map { strdup($0) } + [nil]
    defer { pointers.forEach { free($0) } }
    return pointers.withUnsafeBufferPointer { body($0.baseAddress!) }
}
