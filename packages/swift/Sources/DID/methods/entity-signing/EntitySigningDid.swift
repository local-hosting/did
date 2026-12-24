import Foundation

public let minSigningMultibaseBodyLen = 24
private let didPrefixPattern = try! NSRegularExpression(pattern: "^did:([a-z]+):(.+)$", options: .caseInsensitive)
private let base58BodyPattern = try! NSRegularExpression(pattern: "^[1-9A-HJ-NP-Za-km-z]+$")

public func isValidSigningMultibaseKey(_ multibaseKey: String) -> Bool {
  let trimmed = multibaseKey.trimmingCharacters(in: .whitespacesAndNewlines)
  guard trimmed.hasPrefix("z") || trimmed.hasPrefix("Z") else { return false }
  let body = String(trimmed.dropFirst())
  // Cap length before base58 decode, which is quadratic (CPU DoS).
  guard body.count >= minSigningMultibaseBodyLen, body.count <= maxSigningMultibaseBodyLen else { return false }
  let range = NSRange(body.startIndex..., in: body)
  guard base58BodyPattern.firstMatch(in: body, range: range) != nil else { return false }
  return Data(base58Encoded: body) != nil
}

public struct ParsedEntitySigningDid: Sendable {
  public let method: String
  public let entityKind: String
  public let multibaseKey: String
}

public func parseEntitySigningDid(
  _ did: String,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
) -> ParsedEntitySigningDid? {
  let trimmed = did.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty else { return nil }
  let range = NSRange(trimmed.startIndex..., in: trimmed)
  guard let match = didPrefixPattern.firstMatch(in: trimmed, range: range),
        match.numberOfRanges == 3,
        let methodRange = Range(match.range(at: 1), in: trimmed),
        let keyRange = Range(match.range(at: 2), in: trimmed)
  else { return nil }
  let methodRaw = String(trimmed[methodRange]).lowercased()
  let multibaseKey = String(trimmed[keyRange])
  guard isValidSigningMultibaseKey(multibaseKey) else { return nil }
  if methodRaw == "key" { return nil }
  guard let entityKind = parseEntityMethodName(methodRaw, registry: registry) else { return nil }
  return ParsedEntitySigningDid(method: entityKind, entityKind: entityKind, multibaseKey: multibaseKey)
}

public func formatEntityDidUri(kind: String, multibaseKeyId: String) -> String {
  let id = multibaseKeyId.hasPrefix("z") ? multibaseKeyId : "z\(multibaseKeyId)"
  return "did:\(kind):\(id)"
}

public func multibaseKeyIdFromPublicKey(_ publicKey: PublicKey) throws -> String {
  let prefixed = try addMulticodecPrefix(publicKey.toBuffer())
  return "z\(prefixed.base58EncodedString())"
}

public func extractMultibaseKeyString(_ did: String) -> String? {
  if let parsed = parseEntitySigningDid(did) {
    return parsed.multibaseKey
  }
  let trimmed = did.trimmingCharacters(in: .whitespacesAndNewlines)
  if trimmed.hasPrefix("did:key:") {
    let key = String(trimmed.dropFirst("did:key:".count))
    return key.isEmpty ? nil : key
  }
  guard let colon = trimmed.lastIndex(of: ":"), trimmed.hasPrefix("did:") else { return nil }
  let key = String(trimmed[trimmed.index(after: colon)...])
  guard key.hasPrefix("z") || key.hasPrefix("Z") else { return nil }
  return key
}

public func base58FromSigningDid(_ did: String) -> String {
  guard let key = extractMultibaseKeyString(did) else { return did }
  return key.hasPrefix("z") || key.hasPrefix("Z") ? String(key.dropFirst()) : key
}

public func normalizeSigningDidToBase58(
  _ did: String,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
) -> String {
  let trimmed = did.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty else { return "" }
  let range = NSRange(trimmed.startIndex..., in: trimmed)
  if let match = didPrefixPattern.firstMatch(in: trimmed, range: range),
     match.numberOfRanges >= 2,
     let methodRange = Range(match.range(at: 1), in: trimmed)
  {
    let method = String(trimmed[methodRange]).lowercased()
    if registry.bareBase58StorageMethods.contains(method) {
      return base58FromSigningDid(trimmed)
    }
  }
  if parseEntitySigningDid(trimmed, registry: registry) != nil {
    return base58FromSigningDid(trimmed)
  }
  return trimmed
}

public func signingDidsShareMultibaseKey(_ a: String, _ b: String) -> Bool {
  if a.isEmpty || b.isEmpty { return false }
  if a == b { return true }
  let ba = normalizeSigningDidToBase58(a)
  let bb = normalizeSigningDidToBase58(b)
  return !ba.isEmpty && ba == bb
}

public func canonicalEntitySigningDid(_ did: String, kind: String) -> String {
  let trimmed = did.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty else { return did }
  if parseEntitySigningDid(trimmed) != nil {
    return trimmed
  }
  guard let multibase = extractMultibaseKeyString(trimmed), multibase != trimmed else {
    return trimmed
  }
  guard isValidSigningMultibaseKey(multibase) else { return trimmed }
  return formatEntityDidUri(kind: kind, multibaseKeyId: multibase)
}

public func entityKindFromDid(
  _ did: String,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
) -> String? {
  parseEntitySigningDid(did, registry: registry)?.entityKind
}

/// Entity kind from `did:<method>:` without a valid multibase key.
public func entityKindFromDidLoose(
  _ did: String,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
) -> String? {
  if let strict = entityKindFromDid(did, registry: registry) { return strict }
  let trimmed = did.trimmingCharacters(in: .whitespacesAndNewlines)
  let range = NSRange(trimmed.startIndex..., in: trimmed)
  guard let match = didPrefixPattern.firstMatch(in: trimmed, range: range),
        match.numberOfRanges >= 2,
        let methodRange = Range(match.range(at: 1), in: trimmed)
  else { return nil }
  return parseEntityMethodNameLoose(String(trimmed[methodRange]), registry: registry)
}

public func isValidEntitySigningDid(_ did: String) -> Bool {
  parseEntitySigningDid(did) != nil
}

public func isValidSigningDid(_ did: String) -> Bool {
  guard let multibase = extractMultibaseKeyString(did) else { return false }
  return isValidSigningMultibaseKey(multibase)
}