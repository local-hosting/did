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