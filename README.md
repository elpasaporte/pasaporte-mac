# pasaporte-mac: Spanish for "passport", on the Mac

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

pasaporte-mac gives Safari and every Mac app the passwords and passkeys of a [gopass](https://github.com/gopasspw/gopass) password store, through an AutoFill credential provider extension. It is one of the [elpasaporte](https://github.com/elpasaporte) tools, which bring one gopass store to every device: [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) is the Android client and [puente](https://github.com/elpasaporte/puente) the browser extension.

**Status: the app target is not yet built on this machine.** The core package (`PasaporteCore`) and the login agent build, and their tests pass, with the command line tools alone. The app and its AutoFill extension are sources that type-check against the macOS SDK, and `project.yml` describes their Xcode project, but they need Xcode to become an app bundle. CI on GitHub Actions has Xcode and builds them unsigned. Nobody has run the app or the extension yet.

## How it works

The store stays where gopass keeps it, and gopass does all the cryptography: this app never reads a key or reimplements GPG. Three parts share the core:

- **The app** (`App/`, SwiftUI) holds the settings, turns the login agent on, and refreshes the system's list of credential identities (`ASCredentialIdentityStore`). Password identities come from entry names alone (`web/github.com/alice` is `alice` at `github.com`); passkey identities need their entries under `passkeys/` decrypted, so gopass may ask for the passphrase.
- **The AutoFill extension** (`Extension/`, `ASCredentialProviderViewController`) answers Safari and apps. It fills a password, signs in with a passkey, or saves a new passkey, which it adds to the system's list at once. It runs in the App Sandbox, where it cannot run gopass or reach `gpg-agent`, so it asks the agent.
- **The login agent** (`pasaporte-agent`, `Sources/PasaporteAgent`) is a launchd agent that the app registers with `SMAppService`. It listens on a Mach service named after the app group, serves only a client signed as the extension by the same team, and runs gopass for it.

Every secret comes from `gopass show --password` or `gopass show --noparsing --unsafe`; every write goes through `gopass insert --force --commit-message`, so gopass encrypts for the folder's recipients, commits and pushes as it does on the desktop. A passkey is user-verified only after Touch ID or the login password succeeded in the same ceremony, and a failed or cancelled check cancels it. A password fills only after the same check too, since `gpg-agent` may hold the passphrase; one check covers the fills of the next 60 seconds, kept in the extension's memory only.

The agent runs with no terminal, so `gpg-agent` must ask for the passphrase in a window: [pinentry-mac](https://github.com/GPGTools/pinentry) is required (`brew install pinentry-mac`, then `pinentry-program /opt/homebrew/bin/pinentry-mac` in `~/.gnupg/gpg-agent.conf` and `gpgconf --kill gpg-agent`). The agent runs one gopass at a time. A run that takes longer than 120 seconds is ended with the `gpg` it started, since gopass leads a process group of its own; the extension stops waiting for the agent after 250 seconds.

## Passkeys

`PasaporteCore` reads and writes gopass 1.17.6's passkeys byte for byte, as pasaporte-android does: one `passkey: <json>` line (schema `v` 1, gopass's member order, PKCS#8 keys in Go's encoding) in `passkeys/<rp-id>/<account>`, found in any folder named `passkeys`. ES256 and EdDSA keys sign with CryptoKit and RS256 keys with the Security framework. The authenticator data carries gopass's AAGUID and the BE and BS flags, the attestation is `none`, and the counter stays 0 for synced passkeys; a passkey with `signCount > 0` is advanced and committed before it signs. The tests check all of this against `gopass-1.17.6.json`, which gopass's own Go code made. It is a copy of [formato](https://github.com/elpasaporte/formato)'s vectors, pinned at the formato commit in `Tests/PasaporteCoreTests/Resources/VECTORS_REF`: `just vectors <formato checkout or commit>` updates both, and `just check-vectors`, which CI runs, compares the copy with formato's file at that commit.

## Settings

The settings are one plain file, `$XDG_CONFIG_HOME/pasaporte/config` (`~/.config/pasaporte/config` by default):

```text
store = "~/.local/share/gopass/stores/root"
gopass = "/opt/homebrew/bin/gopass"
```

Both keys are optional. Without `store`, the agent asks `gopass config mounts.path`; without `gopass`, it looks in `/opt/homebrew/bin`, `/usr/local/bin` and `PATH`. Only absolute paths count: `gopass` must start with `/` or `~/`, and a relative folder on `PATH` is skipped. A change rewrites only its own line and keeps comments.

## Build

The core needs only the command line tools and [just](https://github.com/casey/just):

```bash
just ci
```

`just ci` checks the formatting with swift-format, builds with warnings as errors, runs the tests, and type-checks `App/` and `Extension/` against the SDK. The tests never touch a real store: they run a shell stand-in for gopass over plain text files in a temporary folder.

The app needs Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen). Set your Apple team ID first; the app group, the agent's Mach service and its code-signing check are built from it:

```bash
export PASAPORTE_TEAM_ID=ABCDE12345
just app
```

Then open the app once, turn the agent on, and turn Pasaporte on in System Settings > General > AutoFill & Passwords.

## License

MIT, see [LICENSE](LICENSE).
