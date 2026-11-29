import Foundation

public struct AliasFromDidOptions: Sendable {
  public var kind: String?
  public var wordlists: AliasWordTriplet?
  public var profile: AliasKindProfile?
  public var registry: DisplayRegistry?

  public init(
    kind: String? = nil,
    wordlists: AliasWordTriplet? = nil,
    profile: AliasKindProfile? = nil,
    registry: DisplayRegistry? = nil
  ) {
    self.kind = kind
    self.wordlists = wordlists
    self.profile = profile
    self.registry = registry
  }
}

public enum DidDisplayError: Error {
  case invalidInput
  case unsupportedJwk
  case compressFailed
  case emptyWordList(Int)
  case nameFailed(String)
}

private func assertDidString(_ didString: String) throws {
  let trimmed = didString.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmed.isEmpty else { throw DidDisplayError.invalidInput }
  guard trimmed.hasPrefix("did:") else { throw DidDisplayError.invalidInput }
  guard trimmed != "did:", trimmed.split(separator: ":", omittingEmptySubsequences: false).count >= 3 else {
    throw DidDisplayError.invalidInput
  }
}

private func resolveKind(_ didString: String, options: AliasFromDidOptions, registry: DisplayRegistry) -> String {
  if let kind = options.kind?.trimmingCharacters(in: .whitespacesAndNewlines), !kind.isEmpty {
    return kind.lowercased()
  }
  if let parsed = parseEntitySigningDid(didString) {
    return parsed.entityKind.lowercased()
  }
  return registry.defaultKind
}

private func aliasSeedForDid(_ didString: String, kind: String, seedIncludesKind: Bool) -> String {
  let base58 = normalizeSigningDidToBase58(didString)
  if !base58.isEmpty, base58 != didString, didString.contains(":z") {
    return seedIncludesKind ? "\(kind):\(base58)" : base58
  }
  return seedIncludesKind ? "\(kind):\(didString)" : didString
}

public func aliasFromDid(_ didString: String, options: AliasFromDidOptions = .init()) throws -> String {
  try assertDidString(didString)
  if didString.hasPrefix("did:jwk:") { throw DidDisplayError.unsupportedJwk }

  let registry = options.registry ?? getDisplayRegistry()
  let kind = resolveKind(didString, options: options, registry: registry)
  var baseProfile = options.profile ?? resolveAliasKindProfile(kind, registry: registry)
  if let lists = options.wordlists {
    baseProfile = AliasKindProfile(
      wordlists: lists,
      seedIncludesKind: baseProfile.seedIncludesKind,
      dedupSlots: baseProfile.dedupSlots
    )
  }

  let seedIncludesKind = effectiveSeedIncludesKind(kind, profile: baseProfile)
  let dedupSlots = effectiveDedupSlots(kind, profile: baseProfile)
  let seed = aliasSeedForDid(didString, kind: kind, seedIncludesKind: seedIncludesKind)

  do {
    return try generateAliasFromTriplet(
      seed,
      wordlists: baseProfile.wordlists,
      options: .init(dedupSlots: dedupSlots, lowercase: true)
    )
  } catch {
    throw DidDisplayError.nameFailed(error.localizedDescription)
  }
}

public func nameFromDid(_ didString: String, options: AliasFromDidOptions = .init()) throws -> String {
  try aliasToName(aliasFromDid(didString, options: options))
}

public func colorFromDid(_ didString: String, registry: DisplayRegistry? = nil) throws -> String {
  try assertDidString(didString)
  let reg = registry ?? getDisplayRegistry()
  let base58 = normalizeSigningDidToBase58(didString)
  let seed = (!base58.isEmpty && base58 != didString && base58.count >= 6) ? base58 : didString
  return reg.colorFromSeed(seed)
}