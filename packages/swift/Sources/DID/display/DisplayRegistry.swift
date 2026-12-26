import Foundation

public struct AliasKindProfile: Sendable {
  public var wordlists: AliasWordTriplet
  public var seedIncludesKind: Bool?
  public var dedupSlots: Bool?

  public init(wordlists: AliasWordTriplet, seedIncludesKind: Bool? = nil, dedupSlots: Bool? = nil) {
    self.wordlists = wordlists
    self.seedIncludesKind = seedIncludesKind
    self.dedupSlots = dedupSlots
  }
}

public struct DisplayRegistry: Sendable {
  public var profilesByKind: [String: AliasKindProfile]
  public var fallback: AliasKindProfile
  public var defaultKind: String
  public var colorFromSeed: @Sendable (String) -> String

  public init(
    profilesByKind: [String: AliasKindProfile],
    fallback: AliasKindProfile,
    defaultKind: String,
    colorFromSeed: @escaping @Sendable (String) -> String
  ) {
    self.profilesByKind = profilesByKind
    self.fallback = fallback
    self.defaultKind = defaultKind
    self.colorFromSeed = colorFromSeed
  }
}

private let builtinSlot = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]
private let builtinFallback = AliasKindProfile(
  wordlists: (builtinSlot, builtinSlot, builtinSlot),
  seedIncludesKind: false,
  dedupSlots: false
)

public func createDisplayRegistry(
  profilesByKind: [String: AliasKindProfile] = [:],
  fallback: AliasKindProfile,
  defaultKind: String = "user",
  colorFromSeed: (@Sendable (String) -> String)? = nil
) -> DisplayRegistry {
  var map: [String: AliasKindProfile] = [:]
  for (raw, profile) in profilesByKind {
    let kind = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !kind.isEmpty else { continue }
    map[kind] = profile
  }
  return DisplayRegistry(
    profilesByKind: map,
    fallback: fallback,
    defaultKind: defaultKind.isEmpty ? "user" : defaultKind.lowercased(),
    colorFromSeed: colorFromSeed ?? colorFromDidSeed
  )
}

public let defaultDisplayRegistry: DisplayRegistry = createDisplayRegistry(
  profilesByKind: [
    "user": AliasKindProfile(
      wordlists: builtinFallback.wordlists,
      seedIncludesKind: false,
      dedupSlots: false
    )
  ],
  fallback: builtinFallback
)

private var activeDisplayRegistry: DisplayRegistry = defaultDisplayRegistry

public func getDisplayRegistry() -> DisplayRegistry { activeDisplayRegistry }

public func configureDisplayRegistry(_ registry: DisplayRegistry) {
  activeDisplayRegistry = registry
}

public func resolveAliasKindProfile(_ kind: String, registry: DisplayRegistry = getDisplayRegistry()) -> AliasKindProfile {
  let normalized = kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  return registry.profilesByKind[normalized] ?? registry.fallback
}

public func effectiveSeedIncludesKind(_ kind: String, profile: AliasKindProfile) -> Bool {
  if let v = profile.seedIncludesKind { return v }
  return kind.lowercased() != "user"
}

public func effectiveDedupSlots(_ kind: String, profile: AliasKindProfile) -> Bool {
  if let v = profile.dedupSlots { return v }
  return effectiveSeedIncludesKind(kind, profile: profile)
}
/// Merge profiles onto a base registry. Extension profiles win on kind collision;
/// `fallback` / `defaultKind` / `colorFromSeed` come from the extension when set.
public func extendDisplayRegistry(
  _ base: DisplayRegistry,
  profilesByKind: [String: AliasKindProfile] = [:],
  fallback: AliasKindProfile? = nil,
  defaultKind: String? = nil,
  colorFromSeed: (@Sendable (String) -> String)? = nil
) -> DisplayRegistry {
  var merged = base.profilesByKind
  for (kind, profile) in profilesByKind {
    merged[kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] = profile
  }
  return createDisplayRegistry(
    profilesByKind: merged,
    fallback: fallback ?? base.fallback,
    defaultKind: defaultKind ?? base.defaultKind,
    colorFromSeed: colorFromSeed ?? base.colorFromSeed
  )
}
