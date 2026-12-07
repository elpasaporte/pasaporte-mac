import PasaporteCore
import ServiceManagement
import SwiftUI

@main
struct PasaporteApp: App {
    var body: some Scene {
        Window("Pasaporte", id: "main") {
            SettingsView()
        }
        .windowResizability(.contentSize)
    }
}

/// The one window: where the store is, where gopass is, the login agent the
/// extension needs, and the button that refreshes the system's identity list.
struct SettingsView: View {
    @StateObject private var model = SettingsModel()

    var body: some View {
        Form {
            Section("Password store") {
                TextField("Store folder", text: $model.store, prompt: Text("From gopass's config"))
                TextField("gopass", text: $model.gopass, prompt: Text("Found in Homebrew or on PATH"))
                Button("Save settings", action: model.save)
            }
            Section("AutoFill") {
                LabeledContent("Login agent", value: model.agentStatus)
                Button("Turn the agent on", action: model.registerAgent)
                    .disabled(model.agentEnabled)
                Button("Refresh AutoFill identities") { Task { await model.refresh() } }
                    .disabled(model.refreshing)
                Text("Then turn Pasaporte on in System Settings > General > AutoFill & Passwords.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if !model.message.isEmpty {
                Text(model.message)
                    .textSelection(.enabled)
                    .accessibilityLabel("Status: \(model.message)")
            }
        }
        .formStyle(.grouped)
        .frame(width: 520)
    }
}

@MainActor
final class SettingsModel: ObservableObject {
    @Published var store: String
    @Published var gopass: String
    @Published var message = ""
    @Published var refreshing = false
    @Published private(set) var agentStatus = ""
    @Published private(set) var agentEnabled = false

    /// The launchd plist the build writes into Contents/Library/LaunchAgents.
    static let agentPlist = "io.github.elpasaporte.pasaporte.agent.plist"

    private let url = PasaporteCore.Settings.defaultURL()

    init() {
        let settings: PasaporteCore.Settings
        do {
            settings = try PasaporteCore.Settings.load(from: url)
        } catch {
            settings = PasaporteCore.Settings()
            message = "\(url.path) cannot be read; it will not be written over. \(error.localizedDescription)"
        }
        store = settings.store ?? ""
        gopass = settings.gopass ?? ""
        updateAgentStatus()
    }

    private var settings: PasaporteCore.Settings {
        PasaporteCore.Settings(store: store.isEmpty ? nil : store, gopass: gopass.isEmpty ? nil : gopass)
    }

    func save() {
        do {
            try settings.save(to: url)
            message = "Saved to \(url.path)."
        } catch {
            message = "Could not save the settings: \(error.localizedDescription)"
        }
    }

    func registerAgent() {
        do {
            try SMAppService.agent(plistName: Self.agentPlist).register()
        } catch {
            message = "Could not turn the agent on: \(error.localizedDescription)"
        }
        updateAgentStatus()
    }

    private func updateAgentStatus() {
        let status = SMAppService.agent(plistName: Self.agentPlist).status
        agentEnabled = status == .enabled
        agentStatus =
            switch status {
            case .enabled: "On"
            case .requiresApproval: "Waiting for approval in System Settings > General > Login Items"
            case .notFound: "Not in this build"
            default: "Off"
            }
    }

    /// Reads the store (and decrypts the passkey entries, which gopass may ask
    /// a passphrase for) off the main thread, then replaces the system's list.
    func refresh() async {
        refreshing = true
        defer { refreshing = false }
        let settings = settings
        do {
            let identities = try await Task.detached { () throws(VaultError) -> Identities in
                try Vault.open(settings).identities()
            }.value
            try await IdentityStore.replace(with: identities)
            message =
                "\(identities.passwords.count) passwords and \(identities.passkeys.count) passkeys are offered."
                + (identities.errors.isEmpty ? "" : "\nNot read:\n" + identities.errors.joined(separator: "\n"))
        } catch {
            message = "Could not refresh: \(error)"
        }
    }
}
