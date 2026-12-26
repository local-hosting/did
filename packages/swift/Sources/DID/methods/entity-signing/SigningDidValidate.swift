import Foundation

public struct DIDValidationResult: Sendable, Equatable {
  public let valid: Bool
  public let did: String
  public let error: String?

  public init(valid: Bool, did: String, error: String? = nil) {
    self.valid = valid
    self.did = did
    self.error = error
  }
}

public func entitySigningDidMethods(registry: EntitySigningRegistry = getEntitySigningRegistry()) -> [String] {
  registry.methods.sorted()
}

public func isEntitySigningDidMethod(
  _ method: String,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
) -> Bool {
  registry.methods.contains(method.lowercased())
}

public func isEntitySigningDid(_ did: String) -> Bool {
  parseEntitySigningDid(did) != nil
}

public func isDIDEntityString(_ did: String) -> Bool {
  parseEntitySigningDid(did) != nil
}

public func isDidForEntityKind(_ did: String, kind: String) -> Bool {
  entityKindFromDid(did) == kind
}

/// `parseEntitySigningDid` or throw (`Invalid signing DID: …`).
@discardableResult
public func requireSigningDid(_ raw: String) throws -> String {
  let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty, parseEntitySigningDid(trimmed) != nil else {
    let preview = String(trimmed.prefix(48))
    let ellipsis = trimmed.count > 48 ? "…" : ""
    throw DIDError("DID_INVALID", "Invalid signing DID: \(preview)\(ellipsis)")
  }
  return trimmed
}

public func formatSigningDidUri(method: String, multibaseKeyId: String) -> String {
  formatEntityDidUri(kind: method, multibaseKeyId: multibaseKeyId)
}

public struct ValidateSigningDidUriOptions: Sendable {
  public var minLength: Int
  public var maxLength: Int

  public init(minLength: Int = 20, maxLength: Int = 500) {
    self.minLength = minLength
    self.maxLength = maxLength
  }
}

/// Structural validation for entity-signing / did:jwk URIs (not cryptographic trust).
public func validateSigningDidUri(
  _ did: String,
  options: ValidateSigningDidUriOptions = ValidateSigningDidUriOptions()
) -> DIDValidationResult {
  guard !did.isEmpty else {
    return DIDValidationResult(valid: false, did: "", error: "DID must be a non-empty string")
  }
  // Length before any base58 decode (CPU DoS).
  guard did.count >= options.minLength, did.count <= options.maxLength else {
    return DIDValidationResult(valid: false, did: "", error: "Invalid DID length — security validation failed")
  }
  if did.hasPrefix("did:jwk:") {
    return DIDValidationResult(valid: true, did: did)
  }
  guard isEntitySigningDid(did) else {
    return DIDValidationResult(
      valid: false,
      did: "",
      error: "Invalid DID format — expected did:jwk:… or did:<method>:… entity signing URI"
    )
  }
  return DIDValidationResult(valid: true, did: did)
}

/// `did:<method>:<id>` → `did:key:<id>` (same multibase payload).
public func entityDidToDidKey(_ did: String) -> String? {
  guard did.hasPrefix("did:") else { return nil }
  let rest = did.dropFirst("did:".count)
  guard let colon = rest.firstIndex(of: ":"), colon != rest.startIndex else { return nil }
  let id = rest[rest.index(after: colon)...]
  return id.isEmpty ? nil : "did:key:\(id)"
}

public func toDidKey(_ entityDid: String) -> String? {
  entityDidToDidKey(entityDid)
}

public func formatEntityDidFromPublicKey(kind: String, publicKey: PublicKey) throws -> String {
  formatEntityDidUri(kind: kind, multibaseKeyId: try multibaseKeyIdFromPublicKey(publicKey))
}

public func parseAliasEntityKind(_ raw: String, registry: EntitySigningRegistry = getEntitySigningRegistry()) -> String? {
  parseEntityMethodName(raw, registry: registry)
}

/// Method names the entity resolver answers for: registered methods plus aliases to them.
public func entitySigningResolverMethodNames(_ registry: EntitySigningRegistry) -> [String] {
  var names = registry.methods
  for (alias, canonical) in registry.methodAliases where registry.methods.contains(canonical) {
    names.insert(alias)
  }
  return names.sorted()
}
