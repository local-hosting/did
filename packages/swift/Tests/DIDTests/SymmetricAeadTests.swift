import DID
import Foundation
import Testing

@Suite("encryptWithSharedKey / decryptWithSharedKey")
struct SymmetricAeadTests {
  private let key = Data(repeating: 7, count: 32)
  private let aad = Data("locker:did:subject:field-name".utf8)

  @Test("round-trips UTF-8 plaintext with AAD")
  func roundTripWithAAD() throws {
    let message = "Hello, locker PII"
    let enc = try encryptWithSharedKey(key: key, plaintext: message, aad: aad)
    #expect(!enc.iv.isEmpty)
    #expect(!enc.ct.isEmpty)
    #expect(!enc.tag.isEmpty)
    let out = try decryptWithSharedKey(key: key, ciphertext: enc, aad: aad)
    #expect(out == message)
  }

  @Test("round-trips empty string and unicode without AAD")
  func roundTripEmptyAndUnicodeWithoutAAD() throws {
    let enc0 = try encryptWithSharedKey(key: key, plaintext: "")
    #expect(try decryptWithSharedKey(key: key, ciphertext: enc0) == "")

    let unicode = "你好 café"
    let encU = try encryptWithSharedKey(key: key, plaintext: unicode)
    #expect(try decryptWithSharedKey(key: key, ciphertext: encU) == unicode)
  }

  @Test("fails decrypt when AAD mismatches")
  func decryptFailsWhenAADMismatch() throws {
    let enc = try encryptWithSharedKey(key: key, plaintext: "secret", aad: aad)
    #expect(throws: (any Error).self) {
      try decryptWithSharedKey(key: key, ciphertext: enc, aad: Data("other".utf8))
    }
  }

  @Test("fails decrypt with wrong key")
  func decryptFailsWithWrongKey() throws {
    let enc = try encryptWithSharedKey(key: key, plaintext: "secret", aad: aad)
    let other = Data(repeating: 9, count: 32)
    #expect(throws: (any Error).self) {
      try decryptWithSharedKey(key: other, ciphertext: enc, aad: aad)
    }
  }

  @Test("round-trips binary plaintext via decryptToBytes")
  func roundTripBinaryPlaintextViaDecryptToBytes() throws {
    let binary = Data([0, 255, 1, 2, 3])
    let enc = try encryptWithSharedKey(key: key, plaintext: binary)
    let out = try decryptWithSharedKeyToBytes(key: key, ciphertext: enc)
    #expect(out == binary)
  }

  @Test("throws when key is not 32 bytes")
  func encryptRejectsShortKey() {
    let short = Data(repeating: 1, count: 16)
    #expect(throws: SharedKeyCryptoError.self) {
      try encryptWithSharedKey(key: short, plaintext: "x")
    }
  }

  @Test("rejects wrong IV length on decrypt")
  func decryptRejectsWrongIVLength() throws {
    let enc = try encryptWithSharedKey(key: key, plaintext: "x")
    let bad = SharedKeyCiphertext(iv: Data([1, 2, 3]).base64EncodedString(), ct: enc.ct, tag: enc.tag)
    #expect(throws: SharedKeyCryptoError.self) {
      try decryptWithSharedKey(key: key, ciphertext: bad)
    }
  }

  @Test("round-trips binary bytes payload")
  func roundTripSharedKeyBytes() throws {
    let plain = Data([0, 255, 1, 2, 3])
    let boxed = try encryptSharedKeyBytes(key: key, plaintext: plain, aad: aad)
    #expect(boxed.iv.count == 12)
    #expect(boxed.ciphertext.count >= 16)
    let out = try decryptSharedKeyBytes(key: key, payload: boxed, aad: aad)
    #expect(out == plain)
  }

  @Test("accepts a valid JSON wire object and rejects a short IV")
  func sharedKeyCiphertextWireCheck() throws {
    let boxed = try encryptWithSharedKey(key: key, plaintext: "wire")
    #expect(isSharedKeyCiphertext(boxed))
    let shortIv = SharedKeyCiphertext(iv: Data([1, 2, 3]).base64EncodedString(), ct: boxed.ct, tag: boxed.tag)
    #expect(!isSharedKeyCiphertext(shortIv))
  }
}