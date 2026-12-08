import Foundation

/// The XPC interface of `pasaporte-agent`. The AutoFill extension is
/// sandboxed and cannot run gopass, read the store or reach `gpg-agent`; the
/// agent, a login item outside the sandbox, does that for it. Messages are
/// JSON (`AgentRequest` in, `AgentResponse` out) so that the interface stays
/// one method and the whole exchange is tested without XPC. The request
/// goes inside an `AgentCall` with its deadline.
@objc public protocol AgentXPC {
    func perform(_ request: Data, reply: @escaping @Sendable (Data) -> Void)
}

public enum AgentRequest: Codable, Sendable {
    case identities
    case candidates([CredentialMatcher.Target])
    case passkeys(rpId: String)
    case password(record: String)
    case assert(AssertionRequest)
    case register(RegistrationRequest)
}

/// A request and the moment the extension stops waiting for its answer.
/// The agent keeps to it: it answers before the extension gives up, and
/// starts no write in the deadline's last `Vault.writeTime`.
public struct AgentCall: Codable, Sendable {
    public let request: AgentRequest
    public let deadline: Date

    public init(_ request: AgentRequest, deadline: Date) {
        self.request = request
        self.deadline = deadline
    }
}

public enum AgentResponse: Codable, Sendable {
    case identities(Identities)
    case candidates([PasswordIdentity])
    case passkeys(SitePasskeys)
    case password(String)
    case assertion(AssertionResult)
    case registration(RegistrationResult)
    /// The request failed; [excluded] marks a passkey the site already has.
    case failure(message: String, excluded: Bool)
}

/// The agent's side of an exchange: one request, one answer, never a throw.
public enum Agent {
    /// The Mach service name: the app group, so the sandboxed extension may look it up.
    public static func serviceName(appGroup: String) -> String { appGroup + ".agent" }

    /// Answers an encoded `AgentCall`. [vault] opens the store for the
    /// call's deadline; a call that waited past it is refused unread.
    public static func handle(_ call: Data, vault: (Date) throws(VaultError) -> Vault) -> Data {
        let response: AgentResponse
        do {
            let decoded = try JSONDecoder().decode(AgentCall.self, from: call)
            guard decoded.deadline > Date() else { throw VaultError.gopass(.late) }
            response = try perform(decoded.request, vault: try vault(decoded.deadline).until(decoded.deadline))
        } catch let error as VaultError {
            response = .failure(message: error.description, excluded: error == .excluded)
        } catch {
            response = .failure(message: "invalid request: \(error)", excluded: false)
        }
        // Every case encodes: they are plain strings, numbers and data.
        return (try? JSONEncoder().encode(response)) ?? Data()
    }

    static func perform(_ request: AgentRequest, vault: Vault) throws(VaultError) -> AgentResponse {
        switch request {
        case .identities: .identities(vault.identities())
        case .candidates(let targets): .candidates(vault.candidates(for: targets))
        case .passkeys(let rpId): .passkeys(try vault.passkeys(for: rpId))
        case .password(let record): .password(try vault.password(for: record))
        case .assert(let assertion): .assertion(try vault.assert(assertion))
        case .register(let registration): .registration(try vault.register(registration))
        }
    }

    /// The extension's side of a call: [request] with its deadline, `requestTime` from now.
    public static func encode(_ request: AgentRequest, now: Date = Date()) throws -> Data {
        try JSONEncoder().encode(AgentCall(request, deadline: now.addingTimeInterval(requestTime)))
    }

    /// Reads the agent's answer on the extension's side.
    public static func decode(_ response: Data) throws -> AgentResponse {
        try JSONDecoder().decode(AgentResponse.self, from: response)
    }

    /// How long the agent may take over a request, the wait in its queue
    /// included: room for two gopass runs that each wait on pinentry. Every
    /// run ends by the deadline, and no write starts in its last `Vault.writeTime`.
    public static let requestTime: TimeInterval = 2 * Gopass.defaultTimeout

    /// How long the extension waits for an answer: the deadline, plus the
    /// time a run takes to end after it (SIGKILL and the drain) and the XPC hop.
    public static let replyTimeout: TimeInterval = requestTime + 10

    /// The agent did not answer within `replyTimeout`.
    public struct TimedOut: LocalizedError {
        public var errorDescription: String? { "the Pasaporte agent did not answer in time" }
    }

    /// What [start] hands to its callback, or `TimedOut` once [timeout] has
    /// passed. Only the first of the two counts; a later answer is dropped.
    public static func waitForReply<T: Sendable>(
        timeout: TimeInterval, _ start: (@escaping @Sendable (Result<T, any Error>) -> Void) -> Void
    ) async throws -> T {
        let reply = Reply<T>()
        return try await withCheckedThrowingContinuation { continuation in
            reply.continuation = continuation
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { reply.resume(.failure(TimedOut())) }
            start { reply.resume($0) }
        }
    }
}

/// A continuation that is resumed once, by whichever of the answer and the
/// timeout comes first.
private final class Reply<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var _continuation: CheckedContinuation<T, any Error>?

    var continuation: CheckedContinuation<T, any Error>? {
        get { lock.withLock { _continuation } }
        set { lock.withLock { _continuation = newValue } }
    }

    func resume(_ result: Result<T, any Error>) {
        let continuation = lock.withLock {
            defer { _continuation = nil }
            return _continuation
        }
        continuation?.resume(with: result)
    }
}
