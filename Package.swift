// swift-tools-version: 6.2

import Foundation
import PackageDescription

// With the command line tools only, SwiftPM does not always pass the
// swift-testing macro plugin to the test target (`plugin for module
// 'TestingMacros' not found`). Without Xcode the plugin is named here; with
// Xcode, as on CI, SwiftPM finds it and this is empty.
let testingMacros = "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"
let testSettings: [SwiftSetting] =
    FileManager.default.fileExists(atPath: "/Applications/Xcode.app")
        || !FileManager.default.fileExists(atPath: testingMacros)
    ? [] : [.unsafeFlags(["-load-plugin-library", testingMacros])]

// The parts that build and test without Xcode. The app and its AutoFill
// extension are in App/ and Extension/, built by the Xcode project that
// project.yml describes; they use PasaporteCore from this package.
let package = Package(
    name: "Pasaporte",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [
        .library(name: "PasaporteCore", targets: ["PasaporteCore"]),
        .executable(name: "pasaporte-agent", targets: ["PasaporteAgent"]),
    ],
    targets: [
        // The store, the passkey format, the matcher and the gopass runner.
        // Foundation, CryptoKit and Security only: no AppKit, no SwiftUI.
        // pasaporte-ios builds it for the iPhone too; only macOS runs gopass.
        .target(name: "PasaporteCore"),
        // The login agent that the sandboxed extension asks over XPC.
        .executableTarget(
            name: "PasaporteAgent",
            dependencies: ["PasaporteCore"]
        ),
        .testTarget(
            name: "PasaporteCoreTests",
            dependencies: ["PasaporteCore"],
            resources: [.copy("Resources")],
            swiftSettings: testSettings
        ),
    ]
)
