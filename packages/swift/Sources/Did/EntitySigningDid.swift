import Foundation

public let minSigningMultibaseBodyLen = 24
private let didPrefixPattern = try! NSRegularExpression(pattern: "^did:([a-z]+):(.+)$", options: .caseInsensitive)
private let base58BodyPattern = try! NSRegularExpression(pattern: "^[1-9A-HJ-NP-Za-km-z]+$")

public func isValidSigningMultibaseKey(_ multibaseKey: String) -> Bool {
  let trimmed = multibaseKey.trimmingCharacters(in: .whitespacesAndNewlines)
  guard trimmed.hasPrefix("z") || trimmed.hasPrefix("Z") else { return false }
  let body = String(trimmed.dropFirst())
  guard body.count >= minSigningMultibaseBodyLen else { return false }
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