import DID
import XCTest

private struct CryptoParityVectors: Decodable {
  let schema: String
  let curve: String
  let hash: String
  let wireDomains: CryptoParityWireDomains
  let identities: [IdentityRow]
  let sign: [SignRow]
  let verifyHappy: [VerifyRow]
  let verifyReject: [VerifyRow]
  let didParse: [DidParseRow]
  let encrypt: [EncryptRow]
}

private struct IdentityRow: Decodable {
  let id: String
  let mnemonic: String
  let privateKeyHex: String
  let publicKeyHex: String
  let publicKeyCompressedHex: String
  let did: String
}

private struct SignRow: Decodable {
  let id: String
  let identityId: String
  let messageUtf8Hex: String
  let signatureHex: String
}

private struct VerifyRow: Decodable {
  let id: String
  let identityId: String
  let messageUtf8Hex: String
  let signatureHex: String
  let reason: String?
}

private struct DidParseRow: Decodable {
  let id: String
  let did: String
  let expect: String
  let expectedPublicKeyHex: String?
}

private struct EncryptRow: Decodable {
  let id: String
  let recipientIdentityId: String
  let plaintextUtf8Hex: String
  let ephemeralPrivateKeyHex: String
  let nonceHex: String
  let wireBase64: String
}

final class CryptoParityFixtureTests: XCTestCase {
  private var vectors: CryptoParityVectors!

  override func setUpWithError() throws {
    let url = try XCTUnwrap(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let data = try Data(contentsOf: url)
    vectors = try JSONDecoder().decode(CryptoParityVectors.self, from: data)
    configureCryptoParityWireProfile(vectors.wireDomains)
  }

  func testFixtureLoadsWithExpectedSchema() {
    XCTAssertEqual(vectors.schema, "identity-crypto-parity-v1")
    XCTAssertEqual(vectors.curve, "secp256k1")
    XCTAssertEqual(vectors.hash, "sha256")
    XCTAssertFalse(vectors.wireDomains.signingKeyHkdfSalt.isEmpty)
  }

  func testMnemonicIdentitiesMatchGolden() async throws {
    let hkdf = SigningKeyHkdfOptions(salt: signingKeyHkdfSaltFromParityVectors(vectors.wireDomains))
    for row in vectors.identities {
      let seed = try mnemonicToSeed(row.mnemonic)
      let privateData = try deriveSigningPrivateKeyFromSeed(seed, entityKind: "user", hkdfOptions: hkdf)
      let privateKey = try PrivateKey(privateData)
      let publicKey = try privateKey.toPublicKey()
      XCTAssertEqual(privateKey.toHex(), row.privateKeyHex, row.id)
      XCTAssertEqual(publicKey.toHex(), row.publicKeyHex, row.id)
      let multibase = try multibaseKeyIdFromPublicKey(publicKey)
      XCTAssertEqual(formatEntityDidUri(kind: "user", multibaseKeyId: multibase), row.did, row.id)
      let extracted = tryExtractSigningPublicKeyHex(row.did)
      XCTAssertNotNil(extracted, row.id)
      XCTAssertEqual(extracted, row.publicKeyCompressedHex, row.id)
    }
  }

  func testDeterministicSignMatchesGolden() async throws {
    let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.sign {
      let identity = try XCTUnwrap(byId[row.identityId])
      let pk = try PrivateKey(try XCTUnwrap(Data(hexString: identity.privateKeyHex)))
      let msg = try XCTUnwrap(Data(hexString: row.messageUtf8Hex))
      let sig = try await pk.signMessage(msg)
      XCTAssertEqual(sig, row.signatureHex, row.id)
    }
  }

  func testVerifyHappy() async throws {
    let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.verifyHappy {
      let identity = try XCTUnwrap(byId[row.identityId])
      let pub = try PublicKey(try XCTUnwrap(Data(hexString: identity.publicKeyHex)))
      let msg = try XCTUnwrap(Data(hexString: row.messageUtf8Hex))
      let ok = await pub.verifyMessage(signatureHex: row.signatureHex, message: msg)
      XCTAssertTrue(ok, row.id)
    }
  }

  func testVerifyReject() async throws {
    let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.verifyReject {
      let identity = try XCTUnwrap(byId[row.identityId])
      let pub = try PublicKey(try XCTUnwrap(Data(hexString: identity.publicKeyHex)))
      let msg = try XCTUnwrap(Data(hexString: row.messageUtf8Hex))
      let ok = await pub.verifyMessage(signatureHex: row.signatureHex, message: msg)
      XCTAssertFalse(ok, "\(row.id) (\(row.reason ?? ""))")
    }
  }

  func testEncryptDecryptRoundTrip() async throws {
    let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.encrypt {
      let recipient = try XCTUnwrap(byId[row.recipientIdentityId])
      let priv = try PrivateKey(try XCTUnwrap(Data(hexString: recipient.privateKeyHex)))
      let plain = try XCTUnwrap(Data(hexString: row.plaintextUtf8Hex)).utf8String
      let decrypted = try await priv.decrypt(row.wireBase64)
      XCTAssertEqual(decrypted, plain, row.id)
    }
  }

  func testEncryptWireMatchesGolden() throws {
    let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.encrypt {
      let recipient = try XCTUnwrap(byId[row.recipientIdentityId])
      let recipientPub = try PublicKey(try XCTUnwrap(Data(hexString: recipient.publicKeyHex)))
      let msg = try XCTUnwrap(Data(hexString: row.plaintextUtf8Hex))
      let ephemeral = try XCTUnwrap(Data(hexString: row.ephemeralPrivateKeyHex))
      let nonce = try XCTUnwrap(Data(hexString: row.nonceHex))
      let wire = try buildEcdhAesGcmWireBase64(
        message: msg,
        recipientPublicKey: recipientPub,
        ephemeralPrivateKey: ephemeral,
        nonce: nonce
      )
      XCTAssertEqual(wire, row.wireBase64, row.id)
    }
  }

  func testDidParseRows() {
    for row in vectors.didParse {
      let hex = tryExtractSigningPublicKeyHex(row.did)
      if row.expect == "ok" {
        XCTAssertNotNil(hex, row.id)
        XCTAssertEqual(hex, row.expectedPublicKeyHex, row.id)
      } else {
        XCTAssertNil(hex, row.id)
      }
    }
  }

  func testDeriveSigningPrivateKeyUsesFixtureSalt() throws {
    let row = vectors.identities[0]
    let seed = try mnemonicToSeed(row.mnemonic)
    let hkdf = SigningKeyHkdfOptions(salt: signingKeyHkdfSaltFromParityVectors(vectors.wireDomains))
    let derived = try deriveSigningPrivateKeyFromSeed(seed, entityKind: "user", hkdfOptions: hkdf)
    XCTAssertEqual(derived.hexString, row.privateKeyHex)
  }
}

private extension Data {
  var utf8String: String {
    String(decoding: self, as: UTF8.self)
  }
}