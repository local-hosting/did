// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "DID",
  platforms: [.macOS(.v13), .iOS(.v16)],
  products: [
    .library(name: "DID", targets: ["DID"])
  ],
  dependencies: [
    .package(url: "https://github.com/GigaBitcoin/secp256k1.swift", from: "0.21.0"),
    .package(url: "https://github.com/tesseract-one/Bip39.swift", from: "0.2.0")
  ],
  targets: [
    .target(
      name: "DID",
      dependencies: [
        .product(name: "P256K", package: "secp256k1.swift"),
        .product(name: "Bip39", package: "Bip39.swift")
      ],
      path: "Sources/DID",
      swiftSettings: [.swiftLanguageMode(.v5)]
    ),
    .testTarget(
      name: "DIDTests",
      dependencies: ["DID"],
      path: "Tests/DIDTests",
      resources: [.copy("Resources/crypto-parity.vectors.json")],
      swiftSettings: [.swiftLanguageMode(.v5)]
    )
  ]
)