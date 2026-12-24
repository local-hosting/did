import DID
import Foundation
import Testing

private struct JWTParityVectors: Decodable {
  let wireDomains: CryptoParityWireDomains
  let identities: [JWTParityIdentity]
}

private struct JWTParityIdentity: Decodable {
  let privateKeyHex: String
  let did: String
}

@Suite("Generic JWT Utils")
struct JWTUtilsTests {
  @Test("mint and verify round-trip")
  func mintAndVerifyRoundTrip() async throws {
    let url = try #require(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(JWTParityVectors.self, from: Data(contentsOf: url))
    try await WireTestScope.withCryptoParityWireProfile(vectors.wireDomains) {
      let row = try #require(vectors.identities.first)
      let privateKey = try PrivateKey(try #require(Data(hexString: row.privateKeyHex)))
      let publicKey = try privateKey.toPublicKey()
      let jwt = try await JWTUtils.createJWT(did: row.did, privateKey: privateKey, audience: "aud-test")
      let result = await JWTUtils.verifyJWT(jwt, publicKey: publicKey)
      #expect(result.valid)
    }
  }

  @Test("mint with additional claims and no kid")
  func mintWithAdditionalClaimsAndNoKid() async throws {
    let url = try #require(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(JWTParityVectors.self, from: Data(contentsOf: url))
    try await WireTestScope.withCryptoParityWireProfile(vectors.wireDomains) {
      let row = try #require(vectors.identities.first)
      let privateKey = try PrivateKey(try #require(Data(hexString: row.privateKeyHex)))
      let publicKey = try privateKey.toPublicKey()
      let jwt = try await JWTUtils.createJWT(
        did: row.did,
        privateKey: privateKey,
        audience: "aud-access",
        additionalClaims: ["scopes": ["read"]],
        includeKidInHeader: false
      )
      let parsed = JWTUtils.parseJWT(jwt)
      #expect(parsed.valid)
      #expect(parsed.did == row.did)
      #expect(parsed.issuer == row.did)
      #expect(parsed.payload?["scopes"]?.asStringArray == ["read"])
      let verified = await JWTUtils.verifyJWT(jwt, publicKey: publicKey)
      #expect(verified.valid)
    }
  }

  @Test("rejects overflow lifetime (iat near Int.min) without trapping (S-H1)")
  func rejectsOverflowLifetime() {
    let header: [String: Any] = ["alg": "ES256K", "typ": "JWT"]
    let now = Int(Date().timeIntervalSince1970)
    let payload: [String: Any] = [
      "iss": "did:user:zA",
      "sub": "did:user:zA",
      "aud": "aud",
      "exp": now + 3600,
      "iat": Int.min,
      "jti": "overflow-iat"
    ]
    let headerData = try! JSONSerialization.data(withJSONObject: header)
    let payloadData = try! JSONSerialization.data(withJSONObject: payload)
    let jwt = "\(base64UrlEncode(headerData)).\(base64UrlEncode(payloadData)).Zm9v"
    let parsed = JWTUtils.parseJWT(jwt)
    #expect(!parsed.valid)
    #expect(parsed.error != nil)
  }

  @Test("verifyJWT audience binding (S-M1)")
  func verifyAudienceBinding() async throws {
    let url = try #require(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(JWTParityVectors.self, from: Data(contentsOf: url))
    try await WireTestScope.withCryptoParityWireProfile(vectors.wireDomains) {
      let row = try #require(vectors.identities.first)
      let privateKey = try PrivateKey(try #require(Data(hexString: row.privateKeyHex)))
      let publicKey = try privateKey.toPublicKey()
      let jwt = try await JWTUtils.createJWT(did: row.did, privateKey: privateKey, audience: "svc-a")
      let ok = await JWTUtils.verifyJWT(jwt, publicKey: publicKey, audience: "svc-a")
      #expect(ok.valid)
      let bad = await JWTUtils.verifyJWT(jwt, publicKey: publicKey, audience: "svc-b")
      #expect(!bad.valid)
      #expect(bad.error?.contains("audience mismatch") == true)
    }
  }

  @Test("verifyDidJWT binds the signature to the issuer DID")
  func verifyDidJWTBindsIssuer() async throws {
    let url = try #require(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(JWTParityVectors.self, from: Data(contentsOf: url))
    try await WireTestScope.withCryptoParityWireProfile(vectors.wireDomains) {
      let row = try #require(vectors.identities.first)
      let issuerKey = try PrivateKey(try #require(Data(hexString: row.privateKeyHex)))
      let jwt = try await JWTUtils.createJWT(did: row.did, privateKey: issuerKey, audience: "svc-a")
      #expect(await JWTUtils.verifyDidJWT(jwt, audience: "svc-a", subject: row.did).valid)
      #expect(await !JWTUtils.verifyDidJWT(jwt, audience: "svc-b").valid)
      #expect(await !JWTUtils.verifyDidJWT(jwt, audience: "").valid)

      let otherKey = try PrivateKey(Data(repeating: 7, count: 32))
      let forged = try await JWTUtils.createJWT(did: row.did, privateKey: otherKey, audience: "svc-a")
      #expect(await !JWTUtils.verifyDidJWT(forged, audience: "svc-a").valid)
    }
  }

  @Test("challenge fields reject every CR/LF form", arguments: ["a\nb", "a\rb", "a\r\nb"])
  func challengeRejectsLineBreaks(value: String) {
    #expect(throws: JWTError.self) {
      try JWTUtils.generateChallengeMessage(context: .init(nonce: value))
    }
    #expect(throws: JWTError.self) {
      try JWTUtils.generateChallengeMessage(context: .init(nonce: "n", additionalFields: ["Scope": value]))
    }
  }

  @Test("rejects did claim that disagrees with sub (S-M2)")
  func rejectsDidClaimMismatch() {
    let header: [String: Any] = ["alg": "ES256K", "typ": "JWT"]
    let now = Int(Date().timeIntervalSince1970)
    let payload: [String: Any] = [
      "iss": "did:user:zVictim",
      "sub": "did:user:zVictim",
      "did": "did:user:zAttacker",
      "aud": "aud",
      "exp": now + 3600,
      "iat": now,
      "jti": "did-mismatch"
    ]
    let headerData = try! JSONSerialization.data(withJSONObject: header)
    let payloadData = try! JSONSerialization.data(withJSONObject: payload)
    let jwt = "\(base64UrlEncode(headerData)).\(base64UrlEncode(payloadData)).Zm9v"
    let parsed = JWTUtils.parseJWT(jwt)
    #expect(!parsed.valid)
    #expect(parsed.error?.contains("did claim must equal sub") == true)
  }

  @Test
  func jsonValueKeepsIntegersExactAtInt64Bounds() throws {
    let json = Data("[9223372036854775807, 9223372036854775808, -9223372036854775808, 1e300, 1.0]".utf8)
    let raw = try #require(JSONSerialization.jsonObject(with: json) as? [Any])
    let values = raw.compactMap { JSONValue(jsonObject: $0) }
    #expect(values.map(\.asInt) == [Int.max, nil, Int.min, nil, 1])
    #expect(values.map(\.asUnixSeconds) == [Int.max, nil, Int.min, nil, 1])
    #expect(JSONValue.double(9_223_372_036_854_775_808).asUnixSeconds == nil)
    #expect(JSONValue.double(.nan).asUnixSeconds == nil)
    #expect(JSONValue.double(1.5).asUnixSeconds == nil)
  }

  @Test
  func jsonValueDoesNotReadZeroOrOneAsBool() throws {
    let raw = try #require(JSONSerialization.jsonObject(with: Data("[0, 1, true, false]".utf8)) as? [Any])
    #expect(raw.compactMap { JSONValue(jsonObject: $0) } == [.int(0), .int(1), .bool(true), .bool(false)])
    #expect(JSONValue(jsonObject: true) == .bool(true))
    #expect(JSONValue(jsonObject: 1) == .int(1))
  }
}
