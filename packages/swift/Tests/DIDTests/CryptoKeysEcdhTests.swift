import DID
import Foundation
import Testing

@Suite("recipient-crypto")
struct CryptoKeysEcdhTests {
  @Test("encrypt for recipient round-trip")
  func encryptForRecipientRoundTrip() async throws {
    let sender = try PrivateKey(Data(repeating: 3, count: 32))
    let recipientSk = try PrivateKey(Data(repeating: 5, count: 32))
    let recipientPk = try recipientSk.toPublicKey()
    let message = "ecdh-round-trip-payload"
    let wire = try sender.encrypt(message: message, recipientPublicKey: recipientPk)
    let plain = try await recipientSk.decrypt(wire)
    #expect(plain == message)
  }

  @Test("round-trips binary plaintext via decryptToBytes")
  func binaryRoundTrip() async throws {
    let recipient = try PrivateKey(Data(repeating: 5, count: 32))
    let binary = Data([0, 255, 254, 128, 1])
    let wire = try recipient.encrypt(message: binary, recipientPublicKey: recipient.toPublicKey())
    #expect(try await recipient.decryptToBytes(wire) == binary)
    await #expect(throws: (any Error).self) { try await recipient.decrypt(wire) }
  }

  @Test("accepts keys passed as Data slices")
  func acceptsSlicedKeys() async throws {
    let recipient = try PrivateKey((Data([9]) + Data(repeating: 5, count: 32)).dropFirst())
    let publicKey = try PublicKey((Data([9]) + recipient.toPublicKey().toBuffer()).dropFirst())
    #expect(publicKey.toHex() == (try recipient.toPublicKey().toHex()))
    let wire = try recipient.encrypt(message: "sliced", recipientPublicKey: publicKey)
    #expect(try await recipient.decrypt(wire) == "sliced")
  }

  @Test("encryptForRecipient alias round-trip")
  func encryptForRecipientAliasRoundTrip() async throws {
    let sender = try PrivateKey(Data(repeating: 7, count: 32))
    let recipientSk = try PrivateKey(Data(repeating: 9, count: 32))
    let recipientPk = try recipientSk.toPublicKey()
    let message = "encrypt-for-recipient-alias"
    let wire = try sender.encryptForRecipient(message: Data(message.utf8), recipientPublicKey: recipientPk)
    let plain = try await recipientSk.decrypt(wire)
    #expect(plain == message)
  }
}