# Pasaporte for macOS. Everything here runs with the command line tools; the
# `app` recipe needs Xcode and XcodeGen.

sources := "Package.swift Sources Tests App Extension"

# List the recipes.
default:
    @just --list

# Lint, build with warnings as errors, test, and type-check the app and the extension.
ci: lint build test typecheck

# Check the formatting.
lint:
    swift-format lint --strict --recursive {{ sources }}

# Format every Swift file in place.
fmt:
    swift-format format --in-place --recursive {{ sources }}

# Build the core and the agent, with warnings as errors.
build:
    swift build -Xswiftc -warnings-as-errors

# Run the core's tests.
test:
    swift test

# Copy formato's passkey vectors from a local checkout, or download them at a formato commit.
vectors from:
    ./tools/vectors.sh {{ quote(from) }}

# Check that the pinned vectors are formato's file at VECTORS_REF, byte for byte (needs the network).
check-vectors:
    #!/usr/bin/env bash
    set -euo pipefail
    dir=Tests/PasaporteCoreTests/Resources
    ref=$(cat "$dir/VECTORS_REF")
    curl -fsSL "https://raw.githubusercontent.com/elpasaporte/formato/$ref/vectors/gopass-1.17.8.json" \
        | cmp - "$dir/gopass-1.17.8.json"

# Type-check App/ and Extension/ against the macOS SDK and the built core, without Xcode.
typecheck: build
    #!/usr/bin/env bash
    set -euo pipefail
    bin="$(swift build --show-bin-path)"
    for part in App Extension; do
        flags=(-typecheck -swift-version 6 -warnings-as-errors -target "$(uname -m)-apple-macos15.0" -I "$bin" -I "$bin/Modules")
        [ "$part" = Extension ] && flags+=(-parse-as-library)
        xcrun swiftc "${flags[@]}" "$part"/*.swift
    done

# Compile the core for the iPhone simulator, as pasaporte-ios uses it (needs Xcode).
ios:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p build/ios
    find Sources/PasaporteCore -name '*.swift' -print0 | xargs -0 xcrun --sdk iphonesimulator swiftc \
        -emit-module -emit-library -parse-as-library -module-name PasaporteCore -swift-version 6 -warnings-as-errors \
        -target arm64-apple-ios18.0-simulator -o build/ios/libPasaporteCore.dylib

# Generate the Xcode project and build the app, its extension and the agent (needs Xcode and XcodeGen).
app *settings:
    xcodegen
    xcodebuild -project Pasaporte.xcodeproj -scheme Pasaporte -configuration Debug -derivedDataPath build {{ settings }} build
