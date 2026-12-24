#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// AES-256-GCM payload under a shared 32-byte key (`encryptWithSharedKey`).
public struct SharedKeyCiphertext: Codable, Sendable, Equatable {
  public let iv: String
  public let ct: String
  public let tag: String

  public init(iv: String, ct: String, tag: String) {
    self.iv = iv
    self.ct = ct
    self.tag = tag
  }
}

/// Binary AES-256-GCM payload. `ciphertext` is ciphertext || 16-byte tag.
public struct SharedKeyCiphertextBytes: Sendable, Equatable {
  public let iv: Data
  public let ciphertext: Data

  public init(iv: Data, ciphertext: Data) {
    self.iv = iv
    self.ciphertext = ciphertext
  }
}

public enum SharedKeyCryptoError: Error, LocalizedError {
  case invalidKeyLength(expected: Int, got: Int)
  case invalidField(String)
  case invalidBase64(String)
  case invalidIVLength(expected: Int, got: Int)
  case invalidTagLength(expected: Int, got: Int)
  case encryptionFailed
  case decryptionFailed

  public var errorDescription: String? {
    switch self {
    case .invalidKeyLength(let expected, let got):
      return "Shared encryption key must be exactly \(expected) bytes (got \(got))"
    case .invalidField(let message):
      return message
    case .invalidBase64(let message):
      return message
    case .invalidIVLength(let expected, let got):
      return "IV must be exactly \(expected) bytes after base64 decode (got \(got))"
    case .invalidTagLength(let expected, let got):
      return "Auth tag must be exactly \(expected) bytes after base64 decode (got \(got))"
    case .encryptionFailed:
      return "Shared-key encryption failed"
    case .decryptionFailed:
      return "Shared-key decryption failed"
    }
  }
}

private enum SharedKeyAead {
  static let keyLength = 32
  static let ivLength = 12
  static let tagLength = 16
}

private func sharedKeyBytes(_ key: Data) throws -> Data {
  guard key.count == SharedKeyAead.keyLength else {
    throw SharedKeyCryptoError.invalidKeyLength(expected: SharedKeyAead.keyLength, got: key.count)
  }
  return key
}

private func aadBytes(_ aad: Data?) -> Data {
  aad ?? Data()
}

private func decodeRequiredBase64(field: String, value: String, label: String) throws -> Data {
  guard !value.isEmpty else {
    throw SharedKeyCryptoError.invalidField("\(label): \(field) must be a non-empty base64 string")
  }
  guard let data = Data(base64Encoded: value), !data.isEmpty || value == "==" || value == "=" else {
    throw SharedKeyCryptoError.invalidBase64("\(label): invalid base64 for \(field)")
  }
  return data
}

private func decodeCtBase64(_ value: String, label: String) throws -> Data {
  if value.isEmpty { return Data() }
  return try decodeRequiredBase64(field: "ct", value: value, label: label)
}

/// True when `ciphertext` is a `{ iv, ct, tag }` AES-GCM wire object with valid field lengths.
public func isSharedKeyCiphertext(_ ciphertext: SharedKeyCiphertext) -> Bool {
  do {
    let iv = try decodeRequiredBase64(field: "iv", value: ciphertext.iv, label: "SharedKeyCiphertext")
    _ = try decodeCtBase64(ciphertext.ct, label: "SharedKeyCiphertext")
    let tag = try decodeRequiredBase64(field: "tag", value: ciphertext.tag, label: "SharedKeyCiphertext")
    return iv.count == SharedKeyAead.ivLength && tag.count == SharedKeyAead.tagLength
  } catch {
    return false
  }
}

/// AES-256-GCM encrypt to raw IV + combined ciphertext/tag bytes.
public func encryptSharedKeyBytes(
  key: Data,
  plaintext: Data,
  aad: Data? = nil
) throws -> SharedKeyCiphertextBytes {
  let keyBytes = try sharedKeyBytes(key)
  let aadBuf = aadBytes(aad)
  let symmetricKey = SymmetricKey(data: keyBytes)
  let nonce = AES.GCM.Nonce()
  let sealedBox: AES.GCM.SealedBox
  do {
    sealedBox = try AES.GCM.seal(plaintext, using: symmetricKey, nonce: nonce, authenticating: aadBuf)
  } catch {
    throw SharedKeyCryptoError.encryptionFailed
  }
  var combined = Data(sealedBox.ciphertext)
  combined.append(sealedBox.tag)
  return SharedKeyCiphertextBytes(iv: Data(sealedBox.nonce), ciphertext: combined)
}

/// Decrypt a payload produced by `encryptSharedKeyBytes`.
public func decryptSharedKeyBytes(
  key: Data,
  payload: SharedKeyCiphertextBytes,
  aad: Data? = nil
) throws -> Data {
  let keyBytes = try sharedKeyBytes(key)
  let aadBuf = aadBytes(aad)
  guard payload.iv.count == SharedKeyAead.ivLength else {
    throw SharedKeyCryptoError.invalidIVLength(expected: SharedKeyAead.ivLength, got: payload.iv.count)
  }
  guard payload.ciphertext.count >= SharedKeyAead.tagLength else {
    throw SharedKeyCryptoError.invalidTagLength(
      expected: SharedKeyAead.tagLength,
      got: payload.ciphertext.count
    )
  }
  let ct = payload.ciphertext.dropLast(SharedKeyAead.tagLength)
  let tag = payload.ciphertext.suffix(SharedKeyAead.tagLength)
  guard let nonce = try? AES.GCM.Nonce(data: payload.iv) else {
    throw SharedKeyCryptoError.decryptionFailed
  }
  let sealedBox: AES.GCM.SealedBox
  do {
    sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
  } catch {
    throw SharedKeyCryptoError.decryptionFailed
  }
  do {
    return try AES.GCM.open(sealedBox, using: SymmetricKey(data: keyBytes), authenticating: aadBuf)
  } catch {
    throw SharedKeyCryptoError.decryptionFailed
  }
}

/// AES-256-GCM encrypt using a shared 32-byte key (e.g. locker DEK).
public func encryptWithSharedKey(
  key: Data,
  plaintext: Data,
  aad: Data? = nil
) throws -> SharedKeyCiphertext {
  let boxed = try encryptSharedKeyBytes(key: key, plaintext: plaintext, aad: aad)
  let tagStart = boxed.ciphertext.count - SharedKeyAead.tagLength
  return SharedKeyCiphertext(
    iv: boxed.iv.base64EncodedString(),
    ct: boxed.ciphertext.prefix(tagStart).base64EncodedString(),
    tag: boxed.ciphertext.suffix(SharedKeyAead.tagLength).base64EncodedString()
  )
}

/// AES-256-GCM encrypt for UTF-8 string plaintext.
public func encryptWithSharedKey(
  key: Data,
  plaintext: String,
  aad: Data? = nil
) throws -> SharedKeyCiphertext {
  try encryptWithSharedKey(key: key, plaintext: Data(plaintext.utf8), aad: aad)
}

/// Decrypt a payload produced by `encryptWithSharedKey` to raw bytes.
public func decryptWithSharedKeyToBytes(
  key: Data,
  ciphertext: SharedKeyCiphertext,
  aad: Data? = nil
) throws -> Data {
  let iv = try decodeRequiredBase64(field: "iv", value: ciphertext.iv, label: "SharedKeyCiphertext")
  let ct = try decodeCtBase64(ciphertext.ct, label: "SharedKeyCiphertext")
  let tag = try decodeRequiredBase64(field: "tag", value: ciphertext.tag, label: "SharedKeyCiphertext")

  guard iv.count == SharedKeyAead.ivLength else {
    throw SharedKeyCryptoError.invalidIVLength(expected: SharedKeyAead.ivLength, got: iv.count)
  }
  guard tag.count == SharedKeyAead.tagLength else {
    throw SharedKeyCryptoError.invalidTagLength(expected: SharedKeyAead.tagLength, got: tag.count)
  }

  var combined = ct
  combined.append(tag)
  return try decryptSharedKeyBytes(
    key: key,
    payload: SharedKeyCiphertextBytes(iv: iv, ciphertext: combined),
    aad: aad
  )
}

/// Decrypt a payload produced by `encryptWithSharedKey`.
public func decryptWithSharedKey(
  key: Data,
  ciphertext: SharedKeyCiphertext,
  aad: Data? = nil
) throws -> String {
  let plaintext = try decryptWithSharedKeyToBytes(key: key, ciphertext: ciphertext, aad: aad)
  guard let string = String(data: plaintext, encoding: .utf8) else {
    throw SharedKeyCryptoError.decryptionFailed
  }
  return string
}