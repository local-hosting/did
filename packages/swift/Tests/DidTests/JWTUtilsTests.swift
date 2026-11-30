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
}