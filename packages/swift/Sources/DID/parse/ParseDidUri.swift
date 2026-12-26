import Foundation

public struct ParsedDidUri: Sendable, Equatable {
  public let methodName: String
  public let methodSpecificId: String
  public let didUrl: String
  public let fragment: String?
}

private let didUriPattern = try! NSRegularExpression(
  pattern: "^did:([a-z0-9]+):([^#?]+)(#([^?]*))?(\\?.*)?$",
  options: .caseInsensitive
)

/// Generic DID URI syntax (`did:method:id[#fragment][?query]`) — no method-specific checks.
public func parseDidUri(_ input: String) throws -> ParsedDidUri {
  let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
  let range = NSRange(trimmed.startIndex..., in: trimmed)
  guard let match = didUriPattern.firstMatch(in: trimmed, range: range),
        let methodRange = Range(match.range(at: 1), in: trimmed),
        let idRange = Range(match.range(at: 2), in: trimmed)
  else {
    throw DIDError("DID_PARSE", "Invalid DID syntax")
  }
  let fragment = Range(match.range(at: 4), in: trimmed).map { String(trimmed[$0]) }
  return ParsedDidUri(
    methodName: String(trimmed[methodRange]).lowercased(),
    methodSpecificId: String(trimmed[idRange]),
    didUrl: trimmed,
    fragment: fragment
  )
}
