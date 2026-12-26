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

public enum SigningDidDisplayMode: String, Sendable {
  case full
  case truncated
  case multibase
}

public func formatSigningDidDisplay(_ did: String, mode: SigningDidDisplayMode = .truncated) -> String {
  switch mode {
  case .full:
    return did
  case .truncated:
    return truncateSigningDid(did)
  case .multibase:
    guard let multibase = extractMultibaseKeyString(did), !multibase.isEmpty else { return did }
    return multibase
  }
}

/// Display a signing DID from untrusted wire input; `—` when empty, throws when invalid.
public func formatSigningDidFromWire(_ raw: String, mode: SigningDidDisplayMode = .truncated) throws -> String {
  let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty else { return "—" }
  return formatSigningDidDisplay(try requireSigningDid(trimmed), mode: mode)
}

/// Middle-ellipsis for any DID string (`max` characters including the ellipsis halves).
public func truncateDid(_ did: String, max: Int = 24) -> String {
  guard did.count > max else { return did }
  let head = did.prefix(max / 2)
  let tail = did.suffix((max + 1) / 2)
  return "\(head)…\(tail)"
}
