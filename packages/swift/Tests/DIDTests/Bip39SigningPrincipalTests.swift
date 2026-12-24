import DID
import Foundation
import Testing

private struct Bip39ParityVectors: Decodable {
  let identities: [Bip39IdentityRow]
}

private struct Bip39IdentityRow: Decodable {
  let id: String
  let mnemonic: String
  let did: String
  let privateKeyHex: String
  let publicKeyHex: String
}

@Suite("BIP39 → signing principal")
struct Bip39SigningPrincipalTests {
  private static func alphaRow() throws -> Bip39IdentityRow {
    let url = try #require(Bundle.module.url(forResource: "crypto-parity.vectors", withExtension: "json"))
    let vectors = try JSONDecoder().decode(Bip39ParityVectors.self, from: Data(contentsOf: url))
    return try #require(vectors.identities.first { $0.id == "alpha" })
  }

  @Test("derives the same user DID on repeated loads when caller chooses user")
  func repeatedUserDidFromMnemonic() throws {
    try WireTestScope.withDefaultWireProfile {
      let alpha = try Self.alphaRow()
      let seed = try mnemonicToSeed(alpha.mnemonic)
      let first = try createSigningPrincipalFromSeed(seed, kind: "user")
      let second = try createSigningPrincipalFromSeed(seed, kind: "user")
      #expect(first.did == second.did)
      #expect(first.did == alpha.did)
    }
  }

  @Test("matches golden private/public material for alpha when caller chooses user")
  func matchesGoldenMaterialForAlpha() throws {
    try WireTestScope.withDefaultWireProfile {
      let alpha = try Self.alphaRow()
      let seed = try mnemonicToSeed(alpha.mnemonic)
      let principal = try createSigningPrincipalFromSeed(seed, kind: "user")
      #expect(principal.privateKey.toHex() == alpha.privateKeyHex)
      #expect(principal.publicKey.toHex() == alpha.publicKeyHex)
    }
  }

  @Test("same mnemonic yields distinct DIDs when caller chooses distinct registered kinds")
  func distinctKindsWhenCallerChooses() throws {
    try WireTestScope.withDefaultWireProfile {
      let alpha = try Self.alphaRow()
      let seed = try mnemonicToSeed(alpha.mnemonic)
      let user = try createSigningPrincipalFromSeed(seed, kind: "user")
      let worker = try createSigningPrincipalFromSeed(seed, kind: "worker")
      #expect(user.did == alpha.did)
      #expect(user.did != worker.did)
      #expect(worker.did.hasPrefix("did:worker:z"))
    }
  }
}