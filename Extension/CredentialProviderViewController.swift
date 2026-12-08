import AuthenticationServices
import PasaporteCore
import SwiftUI

/// The AutoFill extension. Every secret comes from the login agent, which
/// runs gopass; this side only asks, shows a list, and verifies the user.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = ChoiceModel()
    /// The last check that let a password fill, for this process only.
    private static var grace = VerificationGrace()

    override func loadView() {
        view = NSHostingView(rootView: ChoiceView(model: model, cancel: { [weak self] in self?.cancel(.userCanceled) }))
        preferredContentSize = NSSize(width: 420, height: 320)
    }

    // MARK: Lists, when the person opens Pasaporte from the AutoFill menu

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        showPasswords(for: serviceIdentifiers)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let parameters = Parameters(requestParameters)
        model.load {
            guard case .passkeys(let found) = try await AgentClient.send(.passkeys(rpId: parameters.rpId)) else {
                return []
            }
            // With nothing to offer, the lines that could not be read say why.
            if found.passkeys.isEmpty && !found.errors.isEmpty {
                throw AgentClient.Failure(message: found.errors.joined(separator: "\n"))
            }
            return
                found.passkeys
                .filter { parameters.allowed.isEmpty || parameters.allowed.contains($0.credentialID) }
                .map { Choice(title: $0.userName, detail: $0.rpId, kind: .passkey($0)) }
        } choose: { [weak self] choice in
            guard case .passkey(let passkey) = choice.kind else { return }
            await self?.assert(parameters.with(allowed: [passkey.credentialID]))
        }
    }

    private func showPasswords(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let targets = serviceIdentifiers.map { CredentialMatcher.Target.web($0.identifier) }
        model.load {
            guard case .candidates(let found) = try await AgentClient.send(.candidates(targets)) else { return [] }
            return found.map { Choice(title: $0.user, detail: $0.record, kind: .password($0.record, user: $0.user)) }
        } choose: { [weak self] choice in
            guard case .password(let record, let user) = choice.kind else { return }
            await self?.fillPassword(record: record, user: user)
        }
    }

    // MARK: A credential the system already picked from the identity list

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // gopass may need a passphrase, and a passkey needs user verification:
        // both are interaction, so the system shows this extension's interface.
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        {
            let parameters = Parameters(
                rpId: identity.relyingPartyIdentifier, clientDataHash: request.clientDataHash,
                allowed: [identity.credentialID], preference: request.userVerificationPreference)
            Task { await assert(parameters) }
        } else if let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity,
            let record = identity.recordIdentifier
        {
            Task { await fillPassword(record: record, user: identity.user) }
        } else {
            cancel(.credentialIdentityNotFound)
        }
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
            let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            cancel(.failed)
            return
        }
        Task { await register(request, identity) }
    }

    // MARK: Ceremonies

    private func fillPassword(record: String, user: String) async {
        // gpg-agent may hold the passphrase, so gopass alone would not ask:
        // the person is checked here, at most once a grace period.
        if Self.grace.needsCheck() {
            guard await UserVerification.verify(reason: "fill the password of \(record)") else {
                return cancel(.userCanceled)
            }
            Self.grace.record()
        }
        do {
            guard case .password(let password) = try await AgentClient.send(.password(record: record)) else {
                return cancel(.failed)
            }
            extensionContext.completeRequest(
                withSelectedCredential: ASPasswordCredential(user: user, password: password), completionHandler: nil)
        } catch {
            model.fail(error)
        }
    }

    private func assert(_ parameters: Parameters) async {
        guard
            let verification = PasskeyVerification(
                succeeded: await UserVerification.verify(reason: "sign in to \(parameters.rpId) with a passkey"),
                required: parameters.preference == .required)
        else { return cancel(.userCanceled) }
        let request = AssertionRequest(
            rpId: parameters.rpId, clientDataHash: parameters.clientDataHash, allowed: parameters.allowed,
            verified: verification.verified, verificationRequired: verification.required)
        do {
            guard case .assertion(let result) = try await AgentClient.send(.assert(request)) else {
                return cancel(.failed)
            }
            extensionContext.completeAssertionRequest(
                using: ASPasskeyAssertionCredential(
                    userHandle: result.userHandle, relyingParty: parameters.rpId, signature: result.signature,
                    clientDataHash: parameters.clientDataHash, authenticatorData: result.authenticatorData,
                    credentialID: result.credentialID),
                completionHandler: nil)
        } catch {
            model.fail(error)
        }
    }

    private func register(_ request: ASPasskeyCredentialRequest, _ identity: ASPasskeyCredentialIdentity) async {
        let rpId = identity.relyingPartyIdentifier
        guard
            let verification = PasskeyVerification(
                succeeded: await UserVerification.verify(reason: "save a passkey for \(rpId) in your password store"),
                required: request.userVerificationPreference == .required)
        else { return cancel(.userCanceled) }
        let registration = RegistrationRequest(
            rpId: rpId, userName: identity.userName, userDisplayName: identity.userName,
            userHandle: identity.userHandle, supportedAlgorithms: request.supportedAlgorithms.map(\.rawValue),
            excluded: (request.excludedCredentials ?? []).map(\.credentialID), verified: verification.verified,
            verificationRequired: verification.required)
        do {
            guard case .registration(let result) = try await AgentClient.send(.register(registration)) else {
                return cancel(.failed)
            }
            await offer(result.identity)
            extensionContext.completeRegistrationRequest(
                using: ASPasskeyRegistrationCredential(
                    relyingParty: rpId, clientDataHash: request.clientDataHash, credentialID: result.credentialID,
                    attestationObject: result.attestationObject),
                completionHandler: nil)
        } catch let failure as AgentClient.Failure where failure.excluded {
            cancel(.matchedExcludedCredential)
        } catch {
            model.fail(error)
        }
    }

    /// Adds a new passkey to the system's identity list, so that it is offered
    /// before the next refresh in the app. A failure only delays that: the
    /// passkey is stored, and the app's refresh lists it.
    private func offer(_ passkey: PasskeyIdentity) async {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        // Without incremental updates the store takes only a whole list, which the app makes.
        guard state.isEnabled, state.supportsIncrementalUpdates else { return }
        let identity = ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: passkey.rpId, userName: passkey.userName, credentialID: passkey.credentialID,
            userHandle: passkey.userHandle, recordIdentifier: passkey.record)
        try? await store.saveCredentialIdentities([identity])
    }

    private func cancel(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }
}

/// What a passkey assertion needs, from either way the system asks for one.
private struct Parameters: Sendable {
    let rpId: String
    let clientDataHash: Data
    let allowed: [Data]
    let preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference

    init(
        rpId: String, clientDataHash: Data, allowed: [Data],
        preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    ) {
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.allowed = allowed
        self.preference = preference
    }

    init(_ parameters: ASPasskeyCredentialRequestParameters) {
        self.init(
            rpId: parameters.relyingPartyIdentifier, clientDataHash: parameters.clientDataHash,
            allowed: parameters.allowedCredentials, preference: parameters.userVerificationPreference)
    }

    func with(allowed: [Data]) -> Parameters {
        Parameters(rpId: rpId, clientDataHash: clientDataHash, allowed: allowed, preference: preference)
    }
}
