import Foundation
import PasaporteCore

// pasaporte-agent <app-group> <code-signing-requirement>
//
// The login agent the app registers with SMAppService. launchd starts it on
// the first lookup of its Mach service, which is named after the app group so
// the sandboxed AutoFill extension may reach it. Only a client that meets the
// code-signing requirement (the extension, signed by the same team) is served.
let arguments = CommandLine.arguments
guard arguments.count == 3, !arguments[1].isEmpty, !arguments[2].isEmpty else {
    FileHandle.standardError.write(Data("usage: pasaporte-agent <app-group> <code-signing-requirement>\n".utf8))
    exit(64)
}

/// Serves one connection; requests from every connection run one at a time,
/// so two writes to one entry never race. A request that waited past its
/// deadline in the queue is refused without running gopass.
final class Service: NSObject, AgentXPC {
    private static let queue = DispatchQueue(label: "pasaporte.agent", qos: .userInitiated)

    func perform(_ request: Data, reply: @escaping @Sendable (Data) -> Void) {
        Self.queue.async {
            reply(
                Agent.handle(request) { deadline throws(VaultError) in
                    let settings = (try? Settings.load(from: Settings.defaultURL())) ?? Settings()
                    return try Vault.open(settings, until: deadline)
                })
        }
    }
}

final class Listener: NSObject, NSXPCListenerDelegate {
    let requirement: String

    init(requirement: String) {
        self.requirement = requirement
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: AgentXPC.self)
        connection.exportedObject = Service()
        connection.resume()
        return true
    }
}

let delegate = Listener(requirement: arguments[2])
let listener = NSXPCListener(machServiceName: Agent.serviceName(appGroup: arguments[1]))
listener.delegate = delegate
listener.resume()
dispatchMain()
