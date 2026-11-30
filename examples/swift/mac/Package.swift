// swift-tools-version: 5.9
import PackageDescription

let package = Package(
  name: "DIDMacDemo",
  platforms: [.macOS(.v13)],
  products: [
    .executable(name: "DIDMacDemo", targets: ["DIDMacDemo"])
  ],
  dependencies: [
    .package(path: "../cli")
  ],
  targets: [
    .executableTarget(
      name: "DIDMacDemo",
      dependencies: [
        .product(name: "DIDExampleHelpers", package: "cli")
      ],
      path: ".",
      exclude: ["Package.swift", "Package.resolved", "README.md"],
      sources: ["Sources"]
    )
  ]
)