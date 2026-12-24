@_spi(Testing) import DID
import Foundation
import Testing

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

@Suite("crypto parity vectors (cross-SDK)")
struct CryptoParityFixtureTests {
  private let vectors: CryptoParityVectors

  private func withWire<R>(_ body: () throws -> R) rethrows -> R {
    try WireTestScope.withCryptoParityWireProfile(vectors.wireDomains, body)
  }

  private func withWire<R>(_ body: () async throws -> R) async rethrows -> R {
    try await WireTestScope.withCryptoParityWireProfile(vectors.wireDomains, body)
  }

  init() throws {
    let url = try #require(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let data = try Data(contentsOf: url)
    vectors = try JSONDecoder().decode(CryptoParityVectors.self, from: data)
  }

  @Test("fixture loads with expected schema")
  func fixtureLoadsWithExpectedSchema() {
    #expect(vectors.schema == "identity-crypto-parity-v1")
    #expect(vectors.curve == "secp256k1")
    #expect(vectors.hash == "sha256")
    #expect(!vectors.wireDomains.signingKeyHkdfSalt.isEmpty)
  }

  @Test("mnemonic identities match golden")
  func mnemonicIdentitiesMatchGolden() async throws {
    try await withWire {
      let hkdf = SigningKeyHkdfOptions(salt: signingKeyHkdfSaltFromParityVectors(vectors.wireDomains))
      for row in vectors.identities {
      let seed = try mnemonicToSeed(row.mnemonic)
      let privateData = try deriveSigningPrivateKeyFromSeed(seed, entityKind: "user", hkdfOptions: hkdf)
      let privateKey = try PrivateKey(privateData)
      let publicKey = try privateKey.toPublicKey()
      #expect(privateKey.toHex() == row.privateKeyHex, "\(row.id)")
      #expect(publicKey.toHex() == row.publicKeyHex, "\(row.id)")
      let multibase = try multibaseKeyIdFromPublicKey(publicKey)
      #expect(formatEntityDidUri(kind: "user", multibaseKeyId: multibase) == row.did, "\(row.id)")
      let extracted = tryExtractSigningPublicKeyHex(row.did)
      #expect(extracted != nil, "\(row.id)")
      #expect(extracted == row.publicKeyCompressedHex, "\(row.id)")
      }
    }
  }

  @Test("deterministic sign matches golden")
  func deterministicSignMatchesGolden() async throws {
    try await withWire {
      let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.sign {
      let identity = try #require(byId[row.identityId])
      let pk = try PrivateKey(try #require(Data(hexString: identity.privateKeyHex)))
      let msg = try #require(Data(hexString: row.messageUtf8Hex))
      let sig = try await pk.signMessage(msg)
      #expect(sig == row.signatureHex, "\(row.id)")
      }
    }
  }

  @Test("verify happy paths")
  func verifyHappy() async throws {
    try await withWire {
      let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.verifyHappy {
      let identity = try #require(byId[row.identityId])
      let pub = try PublicKey(try #require(Data(hexString: identity.publicKeyHex)))
      let msg = try #require(Data(hexString: row.messageUtf8Hex))
      let ok = await pub.verifyMessage(signatureHex: row.signatureHex, message: msg)
      #expect(ok, "\(row.id)")
      }
    }
  }

  @Test("verify reject paths")
  func verifyReject() async throws {
    try await withWire {
      let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.verifyReject {
      let identity = try #require(byId[row.identityId])
      let pub = try PublicKey(try #require(Data(hexString: identity.publicKeyHex)))
      let msg = try #require(Data(hexString: row.messageUtf8Hex))
      let ok = await pub.verifyMessage(signatureHex: row.signatureHex, message: msg)
      #expect(!ok, "\(row.id) (\(row.reason ?? ""))")
      }
    }
  }

  @Test("encrypt decrypt round-trip")
  func encryptDecryptRoundTrip() async throws {
    try await withWire {
      let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.encrypt {
      let recipient = try #require(byId[row.recipientIdentityId])
      let priv = try PrivateKey(try #require(Data(hexString: recipient.privateKeyHex)))
      let plain = try #require(Data(hexString: row.plaintextUtf8Hex)).utf8String
      let decrypted = try await priv.decrypt(row.wireBase64)
      #expect(decrypted == plain, "\(row.id)")
      }
    }
  }

  @Test("encrypt wire matches golden")
  func encryptWireMatchesGolden() throws {
    try withWire {
      let byId = Dictionary(uniqueKeysWithValues: vectors.identities.map { ($0.id, $0) })
    for row in vectors.encrypt {
      let recipient = try #require(byId[row.recipientIdentityId])
      let recipientPub = try PublicKey(try #require(Data(hexString: recipient.publicKeyHex)))
      let msg = try #require(Data(hexString: row.plaintextUtf8Hex))
      let ephemeral = try #require(Data(hexString: row.ephemeralPrivateKeyHex))
      let nonce = try #require(Data(hexString: row.nonceHex))
      let wire = try buildEcdhAesGcmWireBase64(
        message: msg,
        recipientPublicKey: recipientPub,
        ephemeralPrivateKey: ephemeral,
        nonce: nonce
      )
      #expect(wire == row.wireBase64, "\(row.id)")
      }
    }
  }

  @Test("DID parse rows")
  func didParseRows() throws {
    try withWire {
      for row in vectors.didParse {
      let hex = tryExtractSigningPublicKeyHex(row.did)
      if row.expect == "ok" {
        #expect(hex != nil, "\(row.id)")
        #expect(hex == row.expectedPublicKeyHex, "\(row.id)")
      } else {
        #expect(hex == nil, "\(row.id)")
      }
      }
    }
  }

  @Test("deriveSigningPrivateKey uses fixture salt")
  func deriveSigningPrivateKeyUsesFixtureSalt() throws {
    try withWire {
      let row = vectors.identities[0]
      let seed = try mnemonicToSeed(row.mnemonic)
      let hkdf = SigningKeyHkdfOptions(salt: signingKeyHkdfSaltFromParityVectors(vectors.wireDomains))
      let derived = try deriveSigningPrivateKeyFromSeed(seed, entityKind: "user", hkdfOptions: hkdf)
      #expect(derived.hexString == row.privateKeyHex)
    }
  }
}

private extension Data {
  var utf8String: String {
    String(decoding: self, as: UTF8.self)
  }
}