# pasaporte-mac: Spanish for "passport", on the Mac

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

pasaporte-mac gives Safari and every Mac app the passwords and passkeys of a [gopass](https://github.com/gopasspw/gopass) password store, through an AutoFill credential provider extension. It is one of the [elpasaporte](https://github.com/elpasaporte) tools, which bring one gopass store to every device: [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) is the Android client and [puente](https://github.com/elpasaporte/puente) the browser extension.

gopass does all the cryptography: the app never reads a key or reimplements GPG. The sandboxed extension asks a login agent, and the agent runs gopass. [docs/design.md](docs/design.md) explains the three parts, the passkey format and the settings.

## Status

**Nobody has run the app or the extension yet.** There is no release yet, so there is no download and no Homebrew cask.

The core package (`PasaporteCore`) and the login agent build, and their tests pass, with the command line tools alone. The app and its AutoFill extension type-check against the macOS SDK but need Xcode to become an app bundle. CI on GitHub Actions has Xcode and builds them unsigned.

## Install

The only way today is to build the app from source with Xcode (see [Build](#build)).

The agent runs with no terminal, so `gpg-agent` must ask for the passphrase in a window. Install [pinentry-mac](https://github.com/GPGTools/pinentry) and tell `gpg-agent` to use it:

```bash
brew install pinentry-mac
echo "pinentry-program /opt/homebrew/bin/pinentry-mac" >> ~/.gnupg/gpg-agent.conf
gpgconf --kill gpg-agent
```

## Use

Open the app once and turn the agent on. Then turn Pasaporte on in System Settings > General > AutoFill & Passwords.

The app finds the store and gopass by itself. To choose them, edit `~/.config/pasaporte/config` (see [Settings](docs/design.md#settings)).

## Build

The core needs only the command line tools and [just](https://github.com/casey/just):

```bash
just ci
```

The app needs Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen). Set your Apple team ID first:

```bash
export PASAPORTE_TEAM_ID=ABCDE12345
just app
```

[docs/design.md](docs/design.md#build-in-detail) says what each recipe does.

## License

MIT, see [LICENSE](LICENSE).
