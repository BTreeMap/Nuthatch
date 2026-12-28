// swift-tools-version:5.10
import PackageDescription

// Each sees all before it: what iOS has and Linux lacks, then app's own modules, then ours.
let modules = [
    "BitwardenResources", "Combine", "CryptoKit", "OSLog", "SwiftUI", "UIKit", "UserNotifications",
    "Networking", "BitwardenSdkSupport", "BitwardenSdk", "BitwardenKit", "BitwardenShared",
    "phone",
]
let settings: [SwiftSetting] = [.unsafeFlags(["-suppress-warnings", "-Xfrontend", "-import-module", "-Xfrontend", "FoundationNetworking"])]
// where build.sh puts app's SDK, built for this machine
let lib = "\(Context.packageDirectory)/lib"
let library: [LinkerSetting] = [.unsafeFlags(["-L\(lib)", "-lbitwarden_uniffi", "-Xlinker", "-rpath=\(lib)"])]
let package = Package(
    name: "phone",
    targets: [.systemLibrary(name: "BitwardenFFI", path: "lib/include")] + modules.enumerated().map { n, name in
        let before = ["BitwardenFFI"] + modules[..<n].map { Target.Dependency(stringLiteral: $0) }
        let path = name.hasPrefix("BitwardenSdk") ? "sdk/Sources/\(name)" : "build/\(name)"
        return name == "phone"
            ? .executableTarget(name: name, dependencies: before, path: path, swiftSettings: settings, linkerSettings: library)
            : .target(name: name, dependencies: before, path: path, swiftSettings: settings)
    }
)
