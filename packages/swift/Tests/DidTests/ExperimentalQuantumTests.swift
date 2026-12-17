#if compiler(>=6.2)
import DID
import Foundation
import Testing

private struct QuantumVector: Decodable {
  let mnemonic: String
  let did: String
  let name: String
  let color: String
}

private let supportsQuantum: Bool = {
  if #available(macOS 26.0, iOS 26.0, *) { return true }
  return false
}()

@Suite("experimental quantum profile")
struct ExperimentalQuantumTests {
  private func fixture() throws -> QuantumVector {
    let url = try #require(Bundle.module.url(forResource: "quantum-experimental.vectors", withExtension: "json"))
    return try JSONDecoder().decode(QuantumVector.self, from: Data(contentsOf: url))
  }

  private func tamper(_ value: String) throws -> String {
    var bytes = try #require(base64UrlDecode(value))
    bytes[0] ^= 1
    return base64UrlEncode(bytes)
  }

  @Test("mnemonic recovers the shared DID and display", .enabled(if: supportsQuantum))
  func deterministicIdentity() throws {
    guard #available(macOS 26.0, iOS 26.0, *) else { return }
    let vector = try fixture()
    let seed = try mnemonicToSeed(vector.mnemonic)
    let first = try QuantumIdentity(seed: seed)
    let second = try QuantumIdentity(seed: seed)
    #expect(first.publicIdentity.did == vector.did)
    #expect(second.publicIdentity.did == vector.did)
    #expect(first.publicIdentity.xWing == second.publicIdentity.xWing)
    #expect(try nameFromDid(vector.did, options: .init(kind: "user", registry: defaultDisplayRegistry)) == vector.name)
    #expect(try colorFromDid(vector.did, registry: defaultDisplayRegistry) == vector.color)
    #expect(throws: QuantumError.self) { try QuantumIdentity(seed: Data(repeating: 0, count: 32)) }
  }

  @Test("both signatures and the encryption-key binding are required", .enabled(if: supportsQuantum))
  func signatures() throws {
    guard #available(macOS 26.0, iOS 26.0, *) else { return }
    let vector = try fixture()
    let identity = try QuantumIdentity(seed: mnemonicToSeed(vector.mnemonic))
    let signer: any QuantumSigner = identity
    let pub = identity.publicIdentity
    let message = Data("offline operation".utf8)
    let sig = try signer.sign(message)
    #expect(signer.algorithm == quantumSignatureAlgorithm)
    #expect(try verifyQuantumIdentity(pub, expectedDid: pub.did))
    #expect(try !verifyQuantumIdentity(pub, expectedDid: pub.did + "x"))
    let changed = QuantumPublicIdentity(
      did: pub.did, ed25519: pub.ed25519, mlDsa65: pub.mlDsa65,
      xWing: try tamper(pub.xWing), binding: pub.binding
    )
    #expect(try !verifyQuantumIdentity(changed, expectedDid: pub.did))
    #expect(try verifyQuantumSignature(pub, expectedDid: pub.did, message: message, signature: sig))
    #expect(try !verifyQuantumSignature(
      pub, expectedDid: pub.did, message: message,
      signature: QuantumSignature(ed25519: tamper(sig.ed25519), mlDsa65: sig.mlDsa65)
    ))
    #expect(try !verifyQuantumSignature(
      pub, expectedDid: pub.did, message: message,
      signature: QuantumSignature(ed25519: sig.ed25519, mlDsa65: tamper(sig.mlDsa65))
    ))
  }

  @Test("HPKE rejects tampering, wrong recipients and downgrades", .enabled(if: supportsQuantum))
  func encryption() throws {
    guard #available(macOS 26.0, iOS 26.0, *) else { return }
    let identity = try QuantumIdentity(seed: mnemonicToSeed(fixture().mnemonic))
    let other = try QuantumIdentity(seed: Data(repeating: 7, count: 64))
    let pub = identity.publicIdentity
    let message = Data("offline operation".utf8)
    let wire = try encryptQuantum(pub, expectedDid: pub.did, plaintext: message)
    #expect(try identity.decrypt(wire) == message)
    #expect(throws: (any Error).self) { try other.decrypt(wire) }
    let downgrade = QuantumCiphertext(suite: "classical", recipient: wire.recipient, enc: wire.enc, ciphertext: wire.ciphertext)
    #expect(throws: (any Error).self) { try identity.decrypt(downgrade) }
    let changed = QuantumCiphertext(
      suite: wire.suite, recipient: wire.recipient, enc: wire.enc, ciphertext: try tamper(wire.ciphertext)
    )
    #expect(throws: (any Error).self) { try identity.decrypt(changed) }
  }
}
#endif
