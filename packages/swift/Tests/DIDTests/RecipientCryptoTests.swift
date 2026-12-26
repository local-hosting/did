import DID
import Foundation
import Testing

@Suite("recipient-crypto")
struct RecipientCryptoTests {
  private let recipient = try! PrivateKey(Data(repeating: 3, count: 32))

  @Test("encryptForRecipient round-trips with recipient private key")
  func encryptForRecipientRoundTrips() async throws {
    let plain = "sealed-payload-" + String(repeating: "ab", count: 16)
    let sealed = try encryptForRecipient(plain, recipientPublicKey: recipient.toPublicKey())
    #expect(sealed != plain)
    #expect(try await decryptFromSender(sealed, privateKey: recipient) == plain)
  }

  @Test("round-trips binary plaintext via decryptFromSenderToBytes")
  func roundTripsBinary() async throws {
    let binary = Data([0, 255, 254, 128, 1])
    let sealed = try encryptAnonymousForRecipient(binary, recipientPublicKey: recipient.toPublicKey())
    #expect(try await decryptFromSenderToBytes(sealed, privateKey: recipient) == binary)
  }

  @Test("rejects binary plaintext on the text path instead of corrupting it")
  func rejectsBinaryOnTextPath() async throws {
    let sealed = try encryptForRecipient(Data([0, 255, 254, 128, 1]), recipientPublicKey: recipient.toPublicKey())
    await #expect(throws: (any Error).self) { try await decryptFromSender(sealed, privateKey: recipient) }
  }

  @Test("publicKeyFromRecipientInput accepts DIDs and key hex")
  func publicKeyFromRecipientInputAcceptsDidAndHex() throws {
    let pub = try recipient.toPublicKey()
    #expect(try publicKeyFromRecipientInput("0x\(pub.toHex())").toHex() == pub.toHex())
    let did = "did:key:\(try multibaseKeyIdFromPublicKey(pub))"
    #expect(try publicKeyFromRecipientInput(did).toHex() == pub.toHex())
    #expect(throws: DIDError.self) { try publicKeyFromRecipientInput("abcd") }
  }

  @Test("deriveEcdhAesGcmKeyFromSharedSecret requires a compressed ephemeral key")
  func deriveKeyRequiresCompressedEphemeral() throws {
    let key = try deriveEcdhAesGcmKeyFromSharedSecret(Data(repeating: 7, count: 33), ephemeralPublicKey: Data(repeating: 2, count: 33))
    #expect(key.count == 32)
    #expect(throws: DIDError.self) {
      try deriveEcdhAesGcmKeyFromSharedSecret(Data(repeating: 7, count: 33), ephemeralPublicKey: Data(count: 65))
    }
    #expect(try normalizeSeed("0a0b") == Data([10, 11]))
    #expect(throws: DIDError.self) { try normalizeSeed("zz") }
  }
}
