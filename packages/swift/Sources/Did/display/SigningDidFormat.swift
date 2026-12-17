import Foundation

public let signingDidDisplaySuffixLength = 4

public func didBase58DisplaySuffix(_ did: String, length: Int = signingDidDisplaySuffixLength) -> String {
  let base58 = base58FromSigningDid(did)
  guard !base58.isEmpty else { return "" }
  if base58.count <= length { return base58 }
  return String(base58.suffix(length))
}

/// Compact display for entity signing DIDs (last N base58 chars of key material).
public func truncateSigningDid(_ did: String) -> String {
  guard !did.isEmpty else { return did }
  if did.hasPrefix("did:") {
    let suffix = didBase58DisplaySuffix(did)
    return suffix.isEmpty ? did : suffix
  }
  if did.hasPrefix("z") {
    let base58 = String(did.dropFirst())
    guard !base58.isEmpty else { return did }
    if base58.count <= signingDidDisplaySuffixLength { return base58 }
    return String(base58.suffix(signingDidDisplaySuffixLength))
  }
  return did
}
