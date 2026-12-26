import DID
import Foundation
import Testing

private let sampleZ = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
private let wireMethods = CreateEntitySigningRegistryOptions(
  methods: ["agent", "host", "org", "resource", "user", "worker"]
)

@Suite("entity-signing did")
struct EntitySigningDidTests {
  @Test("lists registered entity methods from active registry")
  func listsRegisteredMethods() {
    WireTestScope.withEntitySigningRegistry(wireMethods) {
      #expect(entitySigningDidMethods() == ["agent", "host", "org", "resource", "user", "worker"])
      #expect(isEntitySigningDidMethod("USER"))
      #expect(!isEntitySigningDidMethod("key"))
    }
  }

  @Test("narrows with type guards")
  func narrowsWithTypeGuards() {
    WireTestScope.withEntitySigningRegistry(wireMethods) {
      let userDid = "did:user:\(sampleZ)"
      #expect(isEntitySigningDid(userDid))
      #expect(isDIDEntityString(userDid))
      #expect(isDidForEntityKind(userDid, kind: "user"))
      #expect(!isDidForEntityKind(userDid, kind: "resource"))
      #expect(entityKindFromDid(userDid) == "user")
    }
  }

  @Test("formatSigningDidUri returns entity URIs")
  func formatSigningDidUriReturnsEntityUris() {
    #expect(formatSigningDidUri(method: "user", multibaseKeyId: sampleZ) == "did:user:\(sampleZ)")
    #expect(formatSigningDidUri(method: "agent", multibaseKeyId: sampleZ) == "did:agent:\(sampleZ)")
  }

  @Test("requireSigningDid parses typed signing DIDs")
  func requireSigningDidParsesTypedDids() throws {
    try WireTestScope.withEntitySigningRegistry(wireMethods) { () throws in
      let user = formatEntityDidUri(kind: "user", multibaseKeyId: sampleZ)
      #expect(try requireSigningDid("  \(user) ") == user)
      #expect(throws: DIDError.self) { try requireSigningDid("bad") }
      #expect(throws: DIDError.self) { try requireSigningDid("did:key:\(sampleZ)") }
    }
  }

  @Test("rejects fixture host DIDs with readable multibase payloads")
  func rejectsFixtureHostDids() {
    WireTestScope.withEntitySigningRegistry(wireMethods) {
      #expect(parseEntitySigningDid("did:host:zSoundHost") == nil)
      #expect(throws: DIDError.self) { try requireSigningDid("did:host:zSoundHost") }
      #expect(!isEntitySigningDid("did:resource:zHost"))
      #expect(!isEntitySigningDid("did:key:\(sampleZ)"))
    }
  }

  @Test("validateSigningDidUri accepts entity URIs and rejects garbage")
  func validateSigningDidUriAcceptsAndRejects() {
    WireTestScope.withEntitySigningRegistry(wireMethods) {
      let user = formatEntityDidUri(kind: "user", multibaseKeyId: sampleZ)
      #expect(validateSigningDidUri(user) == DIDValidationResult(valid: true, did: user))
      #expect(validateSigningDidUri("did:jwk:eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ").valid)
      #expect(!validateSigningDidUri("not-a-did").valid)
      #expect(!validateSigningDidUri("did:host:zSoundHost").valid)
    }
  }

  @Test("parseAliasEntityKind resolves registry aliases")
  func parseAliasEntityKindResolvesAliases() {
    WireTestScope.withEntitySigningRegistry(
      CreateEntitySigningRegistryOptions(methods: ["host"], methodAliases: ["server": "host", "bot": "agent"])
    ) {
      #expect(parseAliasEntityKind("Server") == "host")
      #expect(parseAliasEntityKind("bot") == nil)
      #expect(entitySigningResolverMethodNames(getEntitySigningRegistry()) == ["host", "server"])
    }
  }
}

@Suite("parseDidUri")
struct ParseDidUriTests {
  @Test("splits method, id, and fragment")
  func splitsMethodIdAndFragment() throws {
    let parsed = try parseDidUri(" did:USER:\(sampleZ)#key-1?x=1 ")
    #expect(parsed.methodName == "user")
    #expect(parsed.methodSpecificId == sampleZ)
    #expect(parsed.fragment == "key-1")
    #expect(parsed.didUrl == "did:USER:\(sampleZ)#key-1?x=1")
    #expect(try parseDidUri("did:key:abc").fragment == nil)
  }

  @Test("rejects invalid syntax")
  func rejectsInvalidSyntax() {
    for input in ["", "did:", "did:user:", "user:abc", "did:us-er:abc"] {
      #expect(throws: DIDError("DID_PARSE", "Invalid DID syntax")) { try parseDidUri(input) }
    }
  }
}
