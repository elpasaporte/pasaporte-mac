# CLAUDE.md

pasaporte-mac: a macOS AutoFill credential provider for a gopass store. `docs/design.md` explains the three parts (app, extension, login agent). Run `just ci` before you say a change is done.

## Rules that matter

- **Never reimplement GPG.** Every read and write of a secret goes through `Gopass` (the gopass CLI as a child process), and nothing else in the package runs gopass. The commit wording of a write is passed with `--commit-message`; passkey writes are `Save secret: <name>`, as in pasaporte-android.
- **Keep `PasaporteCore` free of AppKit and SwiftUI.** Foundation, CryptoKit and Security only. Logic goes there with a test; `App/` and `Extension/` stay thin.
- **Passkeys must stay byte-compatible with gopass 1.17.6.** `GopassInteropTests` checks against `gopass-1.17.8.json`, which gopass's own Go code made: a copy of [formato](https://github.com/elpasaporte/formato)'s vectors, pinned at the formato commit in `VECTORS_REF` beside it. Change the vectors in formato and push them first, then copy them with `just vectors <formato checkout or commit>`; never edit the copy by hand. CI's `just check-vectors` fails when the copy is not formato's file at that commit. A line is only appended, or replaced to move a counting passkey's `signCount`; unknown members are kept.
- **The extension is sandboxed; the agent is not.** The extension reaches the agent only over XPC, on a Mach service named `<app group>.agent`, and the agent serves only a client that meets the code-signing requirement in its launchd plist. Do not give the extension file or process exceptions instead.
- **Report UV only after `UserVerification.verify` succeeded** in the same ceremony. A failed or cancelled check ends a passkey ceremony as cancelled, whatever the site prefers; `PasskeyVerification` holds that rule.
- **No test touches a real store.** Tests use `FakeStore` (a shell stand-in for gopass over plain text in a temporary folder) and throwaway keys. `.gitignore` refuses `*.gpg`, `*.asc` and `.gpg-id`.

## Without Xcode

Only the command line tools are on Parham's Mac. `just typecheck` type-checks `App/` and `Extension/` with `swiftc -typecheck` against the SDK; the bundle is built only by `just app` (XcodeGen and Xcode), which CI runs. `Package.swift` names the swift-testing macro plugin when Xcode is absent. `PasaporteCore.Settings` clashes with SwiftUI's `Settings` scene: qualify it in `App/`.

## Public-repo hygiene

This repository is public; the store is private. Never commit a key, an entry, a real `.gpg-id`, a team ID, a remote URL, or output from a real store.
