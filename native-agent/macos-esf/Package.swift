// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SentinalXESF",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "SentinalXESF", targets: ["SentinalXESF"]),
    ],
    targets: [
        .executableTarget(
            name: "SentinalXESF",
            linkerSettings: [
                .linkedLibrary("EndpointSecurity"),
                .linkedLibrary("bsm"),
            ]
        ),
    ]
)
