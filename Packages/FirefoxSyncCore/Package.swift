// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "FirefoxSyncCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "FirefoxSyncCore",
            targets: ["FirefoxSyncCore"]
        ),
    ],
    targets: [
        .target(
            name: "FirefoxSyncCore",
            path: "Sources/FirefoxSyncCore"
        ),
        .testTarget(
            name: "FirefoxSyncCoreTests",
            dependencies: ["FirefoxSyncCore"],
            path: "Tests/FirefoxSyncCoreTests"
        ),
    ]
)
