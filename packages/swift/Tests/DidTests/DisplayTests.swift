import DID
import Foundation
import Testing

@Suite("display / alias registry")
struct DisplayTests {
  @Test("builtin alias deterministic")
  func builtinAliasDeterministic() throws {
    let lists: AliasWordTriplet = (["alpha", "bravo"], ["charlie", "delta"], ["echo", "foxtrot"])
    let a = try generateAliasFromTriplet("seed", wordlists: lists)
    let b = try generateAliasFromTriplet("seed", wordlists: lists)
    #expect(a == b)
    #expect(a.split(separator: "-").count == 3)
  }

  @Test("colorFromDidSeed returns hex color")
  func colorFromDidSeedReturnsHex() {
    let color = DID.colorFromDidSeed("abc123")
    #expect(color.hasPrefix("#"))
    #expect(color.count == 7)
  }

  @Test("aliasFromDid uses multibase seed not normalized storage key")
  func aliasFromDidUsesMultibaseSeedNotNormalizedStorageKey() throws {
    let lists: AliasWordTriplet = (["alpha", "bravo"], ["charlie", "delta"], ["echo", "foxtrot"])
    let registry = createDisplayRegistry(
      profilesByKind: [
        "user": AliasKindProfile(wordlists: lists, seedIncludesKind: false, dedupSlots: false)
      ],
      fallback: AliasKindProfile(wordlists: lists, seedIncludesKind: false, dedupSlots: false)
    )
    configureDisplayRegistry(registry)
    configureEntitySigningRegistry(
      createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user", "host"]))
    )
    let key = "z7r8otQSEWA8nYqq6jmDXgaVgNVfFWmLxYzg71zi99yykZkC4MncBy2"
    let legacy = "did:key:\(key)"
    let canonical = "did:user:\(key)"
    let legacyAlias = try aliasFromDid(legacy, options: .init(kind: "user"))
    let canonicalAlias = try aliasFromDid(canonical, options: .init(kind: "user"))
    #expect(legacyAlias == canonicalAlias)
  }
}