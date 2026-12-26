// swift-tools-version: 6.0
// Root manifest so SwiftPM can resolve https://github.com/local-hosting/did.git
// Sources and tests stay in packages/swift; keep dependencies in sync with that manifest.
import PackageDescription

let package = Package(
  name: "DID",
  platforms: [.macOS(.v13), .iOS(.v16)],
  products: [
    .library(name: "DID", targets: ["DID"])
  ],
  dependencies: [
    // Pin pre-1.0 minors — `from:` alone allows untested 0.x upgrades (S-L6).
    .package(url: "https://github.com/GigaBitcoin/secp256k1.swift", exact: "0.25.1"),
    .package(url: "https://github.com/tesseract-one/Bip39.swift", exact: "0.2.0"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "3.12.0")
  ],
  targets: [
    .target(
      name: "DID",
      dependencies: [
        .product(name: "P256K", package: "secp256k1.swift"),
        .product(name: "Bip39", package: "Bip39.swift"),
        .product(name: "Crypto", package: "swift-crypto")
      ],
      path: "packages/swift/Sources/DID",
      swiftSettings: [.swiftLanguageMode(.v5)]
    )
  ]
)
