# pasaporte-mac

<p align="center">
  <img src=".github/assets/banner.webp" alt="pasaporte-mac: a panda at a laptop stamps a passport" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/pasaporte-mac/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/pasaporte-mac/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/pasaporte-mac/blob/main/Package.swift"><img src="https://img.shields.io/badge/Swift-macOS-0891b2?style=flat-square" alt="swift"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Pasaporte* is Spanish for "passport". pasaporte-mac gives Safari and every Mac app the passwords and passkeys of your [gopass](https://github.com/gopasspw/gopass) password store, through macOS AutoFill.

- 🔑 **Passwords and passkeys** in Safari and in every app that supports AutoFill.
- 🛡️ **gopass does all the cryptography**: the app never reads a key.
- 📦 **Sandboxed**: the part that talks to apps can't read your files or start a program.

It is part of [El Pasaporte](https://github.com/elpasaporte), a family of tools around one gopass store, with [pasaporte-ios](https://github.com/elpasaporte/pasaporte-ios) for the iPhone and [puente](https://github.com/elpasaporte/puente) for the browser.

> [!WARNING]
> **Nobody has run the app or the extension yet**, and there is no release. The core and the agent have tests that pass, and GitHub Actions builds the whole app without a signature. Use it only if you want to help to try it.

## 🧭 How it works

```mermaid
flowchart LR
  A([Safari or an app]) --> E[AutoFill extension]
  E -->|XPC| L[login agent]
  L --> G[gopass]
  G --> S[(your store)]
  classDef own fill:#6366f1,stroke:#312e81,color:#fff
  classDef store fill:#0891b2,stroke:#164e63,color:#fff
  class E,L own
  class G,S store
```

The extension is in a sandbox, so it asks a small agent, and the agent runs gopass. [docs/design.md](docs/design.md) explains the three parts, the passkey format and the settings.

## 🚀 Build and install

You need Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen), [just](https://github.com/casey/just) and an Apple team ID.

1. Build the app:

   ```bash
   export PASAPORTE_TEAM_ID=ABCDE12345
   just app
   ```

2. The agent runs with no terminal, so `gpg-agent` must ask for the passphrase in a window. Install [pinentry-mac](https://github.com/GPGTools/pinentry) and tell `gpg-agent` to use it:

   ```bash
   brew install pinentry-mac
   echo "pinentry-program /opt/homebrew/bin/pinentry-mac" >> ~/.gnupg/gpg-agent.conf
   gpgconf --kill gpg-agent
   ```

3. Open the app once and turn the agent on.

4. Turn Pasaporte on in **System Settings > General > AutoFill & Passwords**.

The app finds the store and gopass by itself. To choose them, edit `~/.config/pasaporte/config` (see [Settings](docs/design.md#settings)).

## 🛠️ Development

The core needs only the command line tools and just, without Xcode:

```bash
just ci
```

[docs/design.md](docs/design.md#build-in-detail) says what each recipe does.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
