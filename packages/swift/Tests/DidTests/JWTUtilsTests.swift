import DID
import XCTest

private struct JWTParityVectors: Decodable {
  let wireDomains: CryptoParityWireDomains
  let identities: [JWTParityIdentity]
}

private struct JWTParityIdentity: Decodable {
  let privateKeyHex: String
  let did: String
}

final class JWTUtilsTests: XCTestCase {
  func testMintAndVerifyRoundTrip() async throws {
    let url = try XCTUnwrap(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(JWTParityVectors.self, from: Data(contentsOf: url))
    configureCryptoParityWireProfile(vectors.wireDomains)
    let row = try XCTUnwrap(vectors.identities.first)
    let privateKey = try PrivateKey(try XCTUnwrap(Data(hexString: row.privateKeyHex)))
    let publicKey = try privateKey.toPublicKey()
    let jwt = try await JWTUtils.createJWT(did: row.did, privateKey: privateKey, audience: "aud-test")
    let result = await JWTUtils.verifyJWT(jwt, publicKey: publicKey)
    XCTAssertTrue(result.valid, result.error ?? "verify failed")
  }

  func testMintWithAdditionalClaimsAndNoKid() async throws {
    let url = try XCTUnwrap(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(JWTParityVectors.self, from: Data(contentsOf: url))
    configureCryptoParityWireProfile(vectors.wireDomains)
    let row = try XCTUnwrap(vectors.identities.first)
    let privateKey = try PrivateKey(try XCTUnwrap(Data(hexString: row.privateKeyHex)))
    let publicKey = try privateKey.toPublicKey()
    let jwt = try await JWTUtils.createJWT(
      did: row.did,
      privateKey: privateKey,
      audience: "aud-access",
      additionalClaims: ["scopes": ["read"]],
      includeKidInHeader: false
    )
    let parsed = JWTUtils.parseJWT(jwt)
    XCTAssertTrue(parsed.valid, parsed.error ?? "parse failed")
    XCTAssertEqual(parsed.did, row.did)
    XCTAssertEqual(parsed.issuer, row.did)
    XCTAssertEqual(parsed.payload?.jwtStringArray("scopes"), ["read"])
    let verified = await JWTUtils.verifyJWT(jwt, publicKey: publicKey)
    XCTAssertTrue(verified.valid, verified.error ?? "verify failed")
  }
}