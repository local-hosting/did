import DID
import XCTest

final class CryptoKeysEcdhTests: XCTestCase {
  func testEncryptForRecipientRoundTrip() async throws {
    let sender = try PrivateKey(Data(repeating: 3, count: 32))
    let recipientSk = try PrivateKey(Data(repeating: 5, count: 32))
    let recipientPk = try recipientSk.toPublicKey()
    let message = "ecdh-round-trip-payload"
    let wire = try sender.encrypt(message: message, recipientPublicKey: recipientPk)
    let plain = try await recipientSk.decrypt(wire)
    XCTAssertEqual(plain, message)
  }

  func testEncryptForRecipientAliasRoundTrip() async throws {
    let sender = try PrivateKey(Data(repeating: 7, count: 32))
    let recipientSk = try PrivateKey(Data(repeating: 9, count: 32))
    let recipientPk = try recipientSk.toPublicKey()
    let message = "encrypt-for-recipient-alias"
    let wire = try sender.encryptForRecipient(message: Data(message.utf8), recipientPublicKey: recipientPk)
    let plain = try await recipientSk.decrypt(wire)
    XCTAssertEqual(plain, message)
  }
}