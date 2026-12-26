import DID
import Foundation
import Testing

private func publicKey(fill: UInt8) throws -> PublicKey {
  try PrivateKey(Data(repeating: fill, count: 32)).toPublicKey()
}

private func didJwk(_ object: [String: String]) throws -> String {
  let json = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
  return "did:jwk:\(base64UrlEncode(json))"
}

@Suite("entity signing ↔ did:key bridge")
struct EntityDidKeyBridgeTests {
  @Test("toDidKey preserves multibase payload across methods")
  func toDidKeyPreservesMultibase() throws {
    let pub = try publicKey(fill: 4)
    let multibase = try multibaseKeyIdFromPublicKey(pub)
    let entityDid = formatEntityDidUri(kind: "user", multibaseKeyId: multibase)
    let keyDid = try #require(toDidKey(entityDid))
    #expect(keyDid.hasPrefix("did:key:z"))
    #expect(entityDidToDidKey(entityDid) == keyDid)
    WireTestScope.withEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"])) {
      #expect(parseEntitySigningDid(entityDid)?.multibaseKey == multibase)
    }
    #expect(extractPublicKeyFromDidKeySync(keyDid)?.hexString == pub.toHex())
    #expect(entityDidToDidKey("not-a-did") == nil)
  }
}

@Suite("DidResolutionResult shape")
struct ResolutionShapeTests {
  @Test("resolves entity signing DID with verificationMethod and relationships")
  func resolvesEntitySigningDid() async throws {
    let did = try formatEntityDidFromPublicKey(kind: "user", publicKey: PrivateKey(generateSecureRandom(32)).toPublicKey())
    let result = await withEntitySigningRegistry(createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"]))) {
      await createResolver().resolve(did)
    }
    let document = try #require(result.didDocument)
    #expect(document.context == didContextV1)
    #expect(document.verificationMethod?.first?.id == "\(did)#key-1")
    #expect(document.authentication?.first == "\(did)#key-1")
    #expect(result.didResolutionMetadata.contentType == "application/did+json")
  }

  @Test("encodes @context and omits absent members")
  func encodesContext() throws {
    let result = DidResolutionResult.failure("notFound")
    let json = String(decoding: try JSONEncoder().encode(result), as: UTF8.self)
    #expect(json.contains("\"didResolutionMetadata\":{\"error\":\"notFound\"}"))
    let document = String(decoding: try JSONEncoder().encode(DidDocument(id: "did:key:z1")), as: UTF8.self)
    #expect(document.contains("\"@context\""))
  }

  @Test("rejects unsupported methods and malformed DIDs")
  func rejectsUnsupported() async {
    #expect(await createResolver().resolve("did:web:example.com").didResolutionMetadata.error == "methodNotSupported")
    #expect(await createResolver().resolve("nope").didResolutionMetadata.error == "invalidDid")
  }
}

@Suite("entity registry vs default resolver")
struct RegistryResolverLiveTests {
  @Test("default createResolver tracks the active registry (narrow methods)")
  func defaultResolverTracksRegistry() async throws {
    let hostDid = formatEntityDidUri(kind: "host", multibaseKeyId: try multibaseKeyIdFromPublicKey(publicKey(fill: 2)))
    try await withEntitySigningRegistry(createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user", "worker", "agent"]))) {
      let narrowed = await createResolver().resolve(hostDid)
      #expect(narrowed.didDocument == nil)
      #expect(narrowed.didResolutionMetadata.error == "methodNotSupported")
      await #expect(throws: DIDError.self) { try await publicKeyForVerificationMethod(hostDid) }
    }
  }

  @Test("default createResolver resolves alias methods from the active registry")
  func defaultResolverResolvesAliases() async throws {
    let pub = try publicKey(fill: 3)
    let serverDid = "did:server:\(try multibaseKeyIdFromPublicKey(pub))"
    try await withEntitySigningRegistry(createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["host"], methodAliases: ["server": "host"]))) { () async throws in
      #expect(await createResolver().resolve(serverDid).didDocument?.id == serverDid)
      #expect(try await publicKeyForVerificationMethod(serverDid).toHex() == pub.toHex())
    }
  }

  @Test("scoped registry reaches child tasks without touching the process-wide registry")
  func scopedRegistryReachesChildTasks() async {
    let scoped = createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["scoped-kind"]))
    let seen = await withEntitySigningRegistry(scoped) {
      await Task { getEntitySigningRegistry().methods }.value
    }
    #expect(seen == ["scoped-kind"])
    #expect(!getEntitySigningRegistry().methods.contains("scoped-kind"))
  }

  @Test("pinned entity method ignores later registry changes")
  func pinnedEntityMethod() async throws {
    let hostDid = formatEntityDidUri(kind: "host", multibaseKeyId: try multibaseKeyIdFromPublicKey(publicKey(fill: 6)))
    let pinned = createResolver(methods: [
      createEntitySigningMethod(registry: createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["host"])))
    ])
    try await withEntitySigningRegistry(createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"]))) {
      #expect(await pinned.resolve(hostDid).didDocument?.id == hostDid)
      await #expect(throws: DIDError.self) { try await publicKeyForVerificationMethod(hostDid, kid: "\(hostDid)#other", resolver: pinned) }
    }
  }
}

@Suite("did:jwk method")
struct DidJwkMethodTests {
  @Test("resolves a secp256k1 JWK DID document")
  func resolvesJwkDocument() async throws {
    let pub = try publicKey(fill: 1)
    let did = try encodeDidJwkFromPublicKey(pub)
    #expect(try parseDidJwk(did).crv == "secp256k1")
    let result = await jwkMethod.resolve(did)
    #expect(result.didDocument?.id == did)
    #expect(result.didDocument?.verificationMethod?.first?.publicKeyJwk?.crv == "secp256k1")
    let compressed = try jwkToPublicKey(publicKeyToJwk(pub)).toHex()
    #expect(try await publicKeyForVerificationMethod(did).toHex() == compressed)
  }

  @Test("returns invalidDid for non-did:jwk method")
  func returnsInvalidDidForOtherMethods() async {
    let result = await jwkMethod.resolve("did:user:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH")
    #expect(result.didDocument == nil)
    #expect(result.didResolutionMetadata.error == "invalidDid")
  }

  @Test("did:key method resolves multibase verification method")
  func resolvesDidKey() async throws {
    let pub = try publicKey(fill: 8)
    let did = "did:key:\(try multibaseKeyIdFromPublicKey(pub))"
    let result = await keyMethod.resolve(did)
    #expect(result.didDocument?.verificationMethod?.first?.type == "EcdsaSecp256k1VerificationKey2019")
    #expect(try await publicKeyForVerificationMethod(did).toHex() == pub.toHex())
    #expect(await keyMethod.resolve("did:key:zBad").didResolutionMetadata.error == "invalidDid")
  }
}

@Suite("did:jwk encode & parse")
struct JwkEncodingTests {
  @Test("rejects malformed did:jwk payloads")
  func rejectsMalformedPayloads() throws {
    #expect(throws: (any Error).self) { try parseDidJwk("did:user:z6Mk") }
    #expect(throws: (any Error).self) { try parseDidJwk("did:jwk:not-base64url") }
    #expect(throws: (any Error).self) { try parseDidJwk("did:jwk:short") }
    let badJson = "did:jwk:\(base64UrlEncode(Data("not-json-not-json".utf8)))"
    #expect(throws: (any Error).self) { try parseDidJwk(badJson) }
    let wrongCrv = try didJwk(["kty": "EC", "crv": "P-256", "x": "abcdefghijklmnopqrstuv"])
    #expect(throws: (any Error).self) { try parseDidJwk(wrongCrv) }
  }

  @Test("rejects private key member and short coordinates")
  func rejectsPrivateKeyAndShortCoordinates() throws {
    let jwk = try publicKeyToJwk(publicKey(fill: 4))
    let withD = try didJwk(["kty": "EC", "crv": "secp256k1", "x": jwk.x, "y": jwk.y ?? "", "d": jwk.x])
    #expect(throws: JwkError.privateKeyMember) { try parseDidJwk(withD) }
    let shortX = try didJwk(["kty": "EC", "crv": "secp256k1", "x": base64UrlEncode(Data(repeating: 1, count: 16))])
    #expect(throws: JwkError.badCoordinates) { try parseDidJwk(shortX) }
  }
}
