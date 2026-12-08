import Foundation
import LocalAuthentication
import PasaporteCore

/// The extension's way to the store: the login agent, over XPC. The sandbox
/// lets the extension look up a Mach service only when its name starts with
/// the app group, which the build writes into Info.plist.
enum AgentClient {
    struct Failure: LocalizedError {
        let message: String
        /// The site already has a passkey of this store for the account.
        var excluded = false

        var errorDescription: String? { message }
    }

    static func send(_ request: AgentRequest) async throws -> AgentResponse {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "PasaporteAppGroup") as? String, !group.isEmpty
        else { throw Failure(message: "the build set no app group") }
        let body = try Agent.encode(request)
        let connection = NSXPCConnection(machServiceName: Agent.serviceName(appGroup: group))
        connection.remoteObjectInterface = NSXPCInterface(with: AgentXPC.self)
        connection.resume()
        defer { connection.invalidate() }
        // The agent stops at the call's deadline, before this wait ends, so
        // its answer, a failure included, comes back while it is awaited.
        let data: Data = try await Agent.waitForReply(timeout: Agent.replyTimeout) { done in
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                done(.failure(Failure(message: "the Pasaporte agent is not running: \(error.localizedDescription)")))
            }
            guard let agent = proxy as? AgentXPC else {
                done(.failure(Failure(message: "the Pasaporte agent answers another interface")))
                return
            }
            agent.perform(body) { done(.success($0)) }
        }
        let response = try Agent.decode(data)
        if case .failure(let message, let excluded) = response { throw Failure(message: message, excluded: excluded) }
        return response
    }
}

/// User verification: Touch ID, else the login password. A passkey is only
/// reported as user-verified after this succeeded in the same ceremony.
enum UserVerification {
    static func verify(reason: String) async -> Bool {
        let context = LAContext()
        return (try? await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }
}
