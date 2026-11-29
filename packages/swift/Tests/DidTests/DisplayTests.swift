import Did
import XCTest

final class DisplayTests: XCTestCase {
  func testBuiltinAliasDeterministic() throws {
    let lists: AliasWordTriplet = (["alpha", "bravo"], ["charlie", "delta"], ["echo", "foxtrot"])
    let a = try generateAliasFromTriplet("seed", wordlists: lists)
    let b = try generateAliasFromTriplet("seed", wordlists: lists)
    XCTAssertEqual(a, b)
    XCTAssertEqual(a.split(separator: "-").count, 3)
  }

  func testColorFromDidSeed() {
    let color = colorFromDidSeed("abc123")
    XCTAssertTrue(color.hasPrefix("#"))
    XCTAssertEqual(color.count, 7)
  }

  func testAliasFromDidUsesMultibaseSeedNotNormalizedStorageKey() throws {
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
    XCTAssertEqual(legacyAlias, canonicalAlias)
  }
}