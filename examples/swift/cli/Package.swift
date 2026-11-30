// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "DIDExamplesCLI",
  platforms: [.macOS(.v13), .iOS(.v16)],
  products: [
    .executable(name: "identity", targets: ["identity"]),
    .library(name: "DIDExampleHelpers", targets: ["DIDExampleHelpers"])
  ],
  dependencies: [
    .package(path: "../../../packages/swift")
  ],
  targets: [
    .target(
      name: "DIDExampleHelpers",
      dependencies: [.product(name: "DID", package: "swift")],
      path: "lib"
    ),
    .executableTarget(
      name: "identity",
      dependencies: ["DIDExampleHelpers"],
      path: ".",
      exclude: ["Package.swift", "Package.resolved", "README.md", "lib"],
      sources: ["1-identity.swift"]
    )
  ]
)