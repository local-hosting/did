// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "Did",
  platforms: [.macOS(.v13), .iOS(.v16)],
  products: [
    .library(name: "Did", targets: ["Did"])
  ],
  targets: [
    .target(name: "Did", path: "Sources/Did"),
    .testTarget(
      name: "DidTests",
      dependencies: ["Did"],
      path: "Tests/DidTests",
      resources: [.copy("Resources/crypto-parity.vectors.json")]
    )
  ]
)