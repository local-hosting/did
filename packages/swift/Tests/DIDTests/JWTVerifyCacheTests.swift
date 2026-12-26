import DID
import Foundation
import Testing

@Suite("jwt verify cache")
struct JWTVerifyCacheTests {
  @Test("parseExpiresInStrict accepts seconds and unit suffixes")
  func parseExpiresInStrictAcceptsUnits() throws {
    #expect(try parseExpiresInStrict("30s") == 30)
    #expect(try parseExpiresInStrict("15M") == 900)
    #expect(try parseExpiresInStrict(" 12h ") == 43200)
    #expect(try parseExpiresInStrict("2d") == 172_800)
    #expect(try parseExpiresInStrict(90.9) == 90)
    for bad in ["", "h", "+5m", "5w", "1.5h", "five"] {
      #expect(throws: DIDError.self) { try parseExpiresInStrict(bad) }
    }
    #expect(throws: DIDError.self) { try parseExpiresInStrict(0) }
  }

  @Test("cache key separates verifier and bindings")
  func cacheKeySeparatesBindings() throws {
    let a = try PrivateKey(Data(repeating: 1, count: 32)).toPublicKey()
    let b = try PrivateKey(Data(repeating: 2, count: 32)).toPublicKey()
    #expect(jwtVerifyCacheKey("t", publicKey: a) != jwtVerifyCacheKey("t", publicKey: b))
    #expect(jwtVerifyCacheKey("t", publicKey: a, audience: "") != jwtVerifyCacheKey("t", publicKey: a))
    #expect(jwtVerifyCacheKey("t", publicKey: a, audience: "x") != jwtVerifyCacheKey("t", publicKey: a, subject: "x"))
  }

  @Test("successful verification is cached per binding and cleared per jwt")
  func successfulVerificationIsCached() async throws {
    let privateKey = try PrivateKey(Data(repeating: 11, count: 32))
    let publicKey = try privateKey.toPublicKey()
    try await withEntitySigningRegistry(createEntitySigningRegistry(CreateEntitySigningRegistryOptions(methods: ["user"]))) {
    let did = try entitySigningDidFromPublicKey(publicKey, kind: "user")
    let jwt = try await JWTUtils.createJWT(did: did, privateKey: privateKey, audience: "svc-cache")
    clearVerifyCache(jwt)
    #expect(peekJwtVerificationCache(jwt, publicKey: publicKey, audience: "svc-cache") == nil)

    #expect(await JWTUtils.verifyJWT(jwt, publicKey: publicKey, audience: "svc-cache").valid)
    #expect(peekJwtVerificationCache(jwt, publicKey: publicKey, audience: "svc-cache")?.valid == true)
    #expect(peekJwtVerificationCache(jwt, publicKey: publicKey) == nil)

    #expect(await !JWTUtils.verifyJWT(jwt, publicKey: publicKey, audience: "other").valid)
    #expect(peekJwtVerificationCache(jwt, publicKey: publicKey, audience: "other") == nil)

    clearVerifyCache(jwt)
    #expect(peekJwtVerificationCache(jwt, publicKey: publicKey, audience: "svc-cache") == nil)
    }
  }
}
