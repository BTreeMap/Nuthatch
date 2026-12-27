// swift-tools-version:5.10
import PackageDescription

// Each sees all before it: what iOS has and Linux lacks, then app's own modules, then ours.
let modules = [
    "BitwardenResources", "Combine", "CryptoKit", "OSLog", "SwiftUI", "UIKit", "UserNotifications",
    "Networking", "BitwardenSdk", "BitwardenKit", "BitwardenShared",
    "phone",
]
let settings: [SwiftSetting] = [.unsafeFlags(["-suppress-warnings", "-Xfrontend", "-import-module", "-Xfrontend", "FoundationNetworking"])]
let package = Package(
    name: "phone",
    targets: modules.enumerated().map { n, name in
        let before = modules[..<n].map { Target.Dependency(stringLiteral: $0) }
        return name == "phone"
            ? .executableTarget(name: name, dependencies: before, path: "build/\(name)", swiftSettings: settings)
            : .target(name: name, dependencies: before, path: "build/\(name)", swiftSettings: settings)
    }
)
