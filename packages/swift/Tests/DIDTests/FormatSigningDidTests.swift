import DID
import Foundation
import Testing

private let legacy =
  "did:resource:z7r8ooyWaFgbXoWWxq4PsnhqzZvfXY6e5zbvFVT8TfKRsMEwHvpvDqEFuxpGHSCgPKVtfZUcLNNkw9RWEhk8hjvkArcJR"
private let resource =
  "did:resource:z7r8osfZPcaG7rSh2JZqQ7jqVM8LqJYg3KS1wCsr9MjjuMgfswmdZ9XwR6kgNPjsDVWQ9giKUkkiwhV3on9ET7bQJ3gmU"
private let resourceRegistry = CreateEntitySigningRegistryOptions(methods: ["resource"])

@Suite("formatSigningDidDisplay")
struct FormatSigningDidTests {
  @Test("full returns canonical URI")
  func fullReturnsCanonicalUri() {
    #expect(formatSigningDidDisplay(resource, mode: .full) == resource)
  }

  @Test("truncated abbreviates typed signing DIDs")
  func truncatedAbbreviates() {
    WireTestScope.withEntitySigningRegistry(resourceRegistry) {
      #expect(formatSigningDidDisplay(legacy, mode: .truncated) == "rcJR")
      let short = formatSigningDidDisplay(resource, mode: .truncated)
      #expect(short.count == 4)
      #expect(short.count < resource.count)
    }
  }

  @Test("multibase returns z-payload without did method prefix")
  func multibaseReturnsPayload() {
    WireTestScope.withEntitySigningRegistry(resourceRegistry) {
      #expect(formatSigningDidDisplay(legacy, mode: .multibase) == String(legacy.dropFirst("did:resource:".count)))
      #expect(formatSigningDidDisplay(resource, mode: .multibase) == String(resource.dropFirst("did:resource:".count)))
    }
  }

  @Test("returns em dash for empty wire input via formatSigningDidFromWire")
  func emDashForEmptyWire() throws {
    #expect(try formatSigningDidFromWire("  ", mode: .truncated) == "—")
  }

  @Test("rejects invalid wire input")
  func rejectsInvalidWire() {
    #expect(throws: DIDError.self) { try formatSigningDidFromWire("not-a-did") }
  }

  @Test("truncateDid keeps head and tail")
  func truncateDidKeepsHeadAndTail() {
    #expect(truncateDid("did:key:short") == "did:key:short")
    #expect(truncateDid("abcdefghijklmnopqrstuvwxyz", max: 10) == "abcde…vwxyz")
    #expect(truncateDid("abcdefghijk", max: 5) == "ab…ijk")
  }
}

@Suite("display / extend registry")
struct ExtendDisplayRegistryTests {
  @Test("extension profiles win and base settings carry over")
  func extensionProfilesWin() {
    let base = defaultDisplayRegistry
    let profile = AliasKindProfile(wordlists: (["a"], ["b"], ["c"]), seedIncludesKind: true)
    let extended = extendDisplayRegistry(base, profilesByKind: [" Robot ": profile], defaultKind: "robot")
    #expect(extended.profilesByKind["robot"]?.seedIncludesKind == true)
    #expect(extended.defaultKind == "robot")
    #expect(extended.profilesByKind.count == base.profilesByKind.count + 1)
    #expect(extended.fallback.wordlists.0 == base.fallback.wordlists.0)
  }
}
