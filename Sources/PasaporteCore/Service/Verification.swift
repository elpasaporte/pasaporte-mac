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

/// Whether filling a password needs the person checked first. A check that
/// passed covers the fills of the next [duration] seconds, so a page that
/// asks twice does not prompt twice. The time lives in memory only: a new
/// extension process asks again.
public struct VerificationGrace: Sendable {
    public static let defaultDuration: TimeInterval = 60

    public let duration: TimeInterval
    private var lastCheck: Date?

    public init(duration: TimeInterval = defaultDuration) {
        self.duration = duration
    }

    /// True before any check, once [duration] has passed since the last one,
    /// and when the clock went back.
    public func needsCheck(at now: Date = Date()) -> Bool {
        guard let lastCheck else { return true }
        let elapsed = now.timeIntervalSince(lastCheck)
        return elapsed < 0 || elapsed >= duration
    }

    /// Records a check that passed at [now].
    public mutating func record(at now: Date = Date()) {
        lastCheck = now
    }
}
