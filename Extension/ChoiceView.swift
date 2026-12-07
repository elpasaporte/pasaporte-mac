import PasaporteCore
import SwiftUI

/// One row of the extension's list: a password or a passkey to use.
struct Choice: Identifiable, Sendable {
    enum Kind: Sendable {
        case password(String, user: String)
        case passkey(PasskeyIdentity)
    }

    let title: String
    let detail: String
    let kind: Kind

    var id: String {
        switch kind {
        case .password(let record, _): "password:" + record
        case .passkey(let passkey): "passkey:" + Base64URL.encode(passkey.credentialID)
        }
    }
}

@MainActor
final class ChoiceModel: ObservableObject {
    enum State {
        case loading
        case ready([Choice])
        case failed(String)
    }

    @Published private(set) var state = State.loading
    private var onChoose: @MainActor (Choice) async -> Void = { _ in }

    func load(
        _ fetch: @escaping @Sendable () async throws -> [Choice],
        choose: @escaping @MainActor (Choice) async -> Void
    ) {
        state = .loading
        onChoose = choose
        Task {
            do {
                state = .ready(try await fetch())
            } catch {
                fail(error)
            }
        }
    }

    func choose(_ choice: Choice) {
        state = .loading
        Task { await onChoose(choice) }
    }

    func fail(_ error: any Error) {
        state = .failed(error.localizedDescription)
    }
}

struct ChoiceView: View {
    @ObservedObject var model: ChoiceModel
    let cancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Pasaporte").font(.headline)
            switch model.state {
            case .loading:
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            case .failed(let message):
                Text(message).foregroundStyle(.red).textSelection(.enabled)
                Spacer()
            case .ready(let choices) where choices.isEmpty:
                Text("Nothing in the store matches this sign-in.").foregroundStyle(.secondary)
                Spacer()
            case .ready(let choices):
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(choices) { choice in
                            Button {
                                model.choose(choice)
                            } label: {
                                VStack(alignment: .leading) {
                                    Text(choice.title)
                                    Text(choice.detail).font(.caption).foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("\(choice.title), \(choice.detail)")
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: cancel).keyboardShortcut(.cancelAction)
            }
        }
        .padding()
    }
}
