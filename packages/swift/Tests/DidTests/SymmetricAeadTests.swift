import DID
import XCTest

final class SymmetricAeadTests: XCTestCase {
  private let key = Data(repeating: 7, count: 32)
  private let aad = Data("locker:did:subject:field-name".utf8)

  func testRoundTripWithAAD() throws {
    let message = "Hello, locker PII"
    let enc = try encryptWithSharedKey(key: key, plaintext: message, aad: aad)
    XCTAssertFalse(enc.iv.isEmpty)
    XCTAssertFalse(enc.ct.isEmpty)
    XCTAssertFalse(enc.tag.isEmpty)
    let out = try decryptWithSharedKey(key: key, ciphertext: enc, aad: aad)
    XCTAssertEqual(out, message)
  }

  func testRoundTripEmptyAndUnicodeWithoutAAD() throws {
    let enc0 = try encryptWithSharedKey(key: key, plaintext: "")
    XCTAssertEqual(try decryptWithSharedKey(key: key, ciphertext: enc0), "")

    let unicode = "你好 café"
    let encU = try encryptWithSharedKey(key: key, plaintext: unicode)
    XCTAssertEqual(try decryptWithSharedKey(key: key, ciphertext: encU), unicode)
  }

  func testDecryptFailsWhenAADMismatch() throws {
    let enc = try encryptWithSharedKey(key: key, plaintext: "secret", aad: aad)
    XCTAssertThrowsError(
      try decryptWithSharedKey(key: key, ciphertext: enc, aad: Data("other".utf8))
    )
  }

  func testDecryptFailsWithWrongKey() throws {
    let enc = try encryptWithSharedKey(key: key, plaintext: "secret", aad: aad)
    let other = Data(repeating: 9, count: 32)
    XCTAssertThrowsError(try decryptWithSharedKey(key: other, ciphertext: enc, aad: aad))
  }

  func testRoundTripBinaryPlaintextViaDecryptToBytes() throws {
    let binary = Data([0, 255, 1, 2, 3])
    let enc = try encryptWithSharedKey(key: key, plaintext: binary)
    let out = try decryptWithSharedKeyToBytes(key: key, ciphertext: enc)
    XCTAssertEqual(out, binary)
  }

  func testEncryptRejectsShortKey() {
    let short = Data(repeating: 1, count: 16)
    XCTAssertThrowsError(try encryptWithSharedKey(key: short, plaintext: "x")) { error in
      guard case SharedKeyCryptoError.invalidKeyLength = error else {
        return XCTFail("Expected invalidKeyLength, got \(error)")
      }
    }
  }

  func testDecryptRejectsWrongIVLength() throws {
    let enc = try encryptWithSharedKey(key: key, plaintext: "x")
    let bad = SharedKeyCiphertext(iv: Data([1, 2, 3]).base64EncodedString(), ct: enc.ct, tag: enc.tag)
    XCTAssertThrowsError(try decryptWithSharedKey(key: key, ciphertext: bad)) { error in
      guard case SharedKeyCryptoError.invalidIVLength = error else {
        return XCTFail("Expected invalidIVLength, got \(error)")
      }
    }
  }
}