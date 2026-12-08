import Foundation

/// What a passkey ceremony may report after the extension asked for user
/// verification (Touch ID, else the login password).
public struct PasskeyVerification: Sendable, Equatable {
    /// Always true: a ceremony goes on only after the check succeeded.
    public let verified: Bool
    /// The site asked for user verification.
    public let required: Bool

    /// Nil when the check failed or the person cancelled it: the ceremony
    /// then ends as cancelled, whatever the site's preference, so a passkey
    /// never signs or is saved without the person's consent.
    public init?(succeeded: Bool, required: Bool) {
        guard succeeded else { return nil }
        self.verified = true
        self.required = required
    }
}
