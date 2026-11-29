import CryptoKit
import Foundation

public enum CryptoKeysError: Error {
  case seedTooShort
  case derivationFailed
  case invalidPrivateKey
  case invalidPublicKey
  case encryptFailed
  case decryptFailed
  case emptyCiphertext
}

private let encryptionSchemeEcdhAesGcm: UInt8 = 0x01
private let aesGcmNonceLength = 12

public func deriveEcdhAesGcmSymmetricKey(fromSharedSecret shared: Data) -> SymmetricKey {
  let ikm = shared.count > 1 ? shared.dropFirst() : shared
  return HKDF<CryptoKit.SHA256>.deriveKey(
    inputKeyMaterial: SymmetricKey(data: ikm),
    salt: ecdhAesGcmHkdfSaltData(),
    info: ecdhAesGcmHkdfInfoData(),
    outputByteCount: 32
  )
}

public final class PublicKey: @unchecked Sendable {
  private let key: Data

  public init(_ key: Data) throws {
    try Self.validate(key)
    self.key = key
  }

  public func toBuffer() -> Data { key }
  public func toHex() -> String { key.hexString }

  public func verifyMessage(signatureHex: String, message: Data) async -> Bool {
    guard signatureHex.count == 128,
          let signature = Data(hexString: signatureHex),
          signature.count == 64
    else {
      return false
    }
    return Secp256k1BridgeFactory.shared().verify(signature: signature, message: message, publicKey: key)
  }

  private static func validate(_ key: Data) throws {
    guard !key.isEmpty, !key.allSatisfy({ $0 == 0 }) else {
      throw CryptoKeysError.invalidPublicKey
    }
    let validFormat =
      (key.count == 65 && key[0] == 0x04) ||
      (key.count == 33 && (key[0] == 0x02 || key[0] == 0x03)) ||
      key.count == 64
    guard validFormat else { throw CryptoKeysError.invalidPublicKey }
  }
}

public final class PrivateKey: @unchecked Sendable {
  private let key: Data

  public init(_ key: Data) throws {
    guard key.count == 32, key.contains(where: { $0 != 0 }) else {
      throw CryptoKeysError.invalidPrivateKey
    }
    self.key = key
  }

  public func toBuffer() -> Data { key }
  public func toHex() -> String { key.hexString }

  public func toPublicKey() throws -> PublicKey {
    guard let uncompressed = Secp256k1BridgeFactory.shared().getPublicKey(privateKey: key, compressed: false) else {
      throw CryptoKeysError.invalidPrivateKey
    }
    return try PublicKey(uncompressed)
  }

  public func signMessage(_ message: Data) async throws -> String {
    guard let sig = Secp256k1BridgeFactory.shared().sign(message: message, privateKey: key) else {
      throw CryptoKeysError.invalidPrivateKey
    }
    return sig.hexString
  }

  public func decrypt(_ encryptedMessage: String) async throws -> String {
    let combined: Data
    if encryptedMessage.allSatisfy(\.isHexDigit), let decoded = Data(hexString: encryptedMessage) {
      combined = decoded
    } else if let decoded = Data(base64Encoded: encryptedMessage) {
      combined = decoded
    } else {
      throw CryptoKeysError.decryptFailed
    }
    guard let scheme = combined.first, scheme == encryptionSchemeEcdhAesGcm else {
      throw CryptoKeysError.decryptFailed
    }
    let minLen = 1 + 33 + aesGcmNonceLength + 16
    guard combined.count >= minLen else { throw CryptoKeysError.decryptFailed }
    let ephemeralPublicKey = combined.subdata(in: 1..<(1 + 33))
    let nonceBytes = combined.subdata(in: (1 + 33)..<(1 + 33 + aesGcmNonceLength))
    let ciphertextAndTag = combined.dropFirst(1 + 33 + aesGcmNonceLength)
    guard let shared = Secp256k1BridgeFactory.shared().getSharedSecret(
      privateKey: key,
      publicKey: ephemeralPublicKey,
      compressed: true
    ) else {
      throw CryptoKeysError.decryptFailed
    }
    let symmetricKey = deriveEcdhAesGcmSymmetricKey(fromSharedSecret: shared)
    guard let nonce = try? AES.GCM.Nonce(data: nonceBytes) else { throw CryptoKeysError.decryptFailed }
    let sealed = try AES.GCM.SealedBox(
      nonce: nonce,
      ciphertext: ciphertextAndTag.dropLast(16),
      tag: ciphertextAndTag.suffix(16)
    )
    let plaintext = try AES.GCM.open(sealed, using: symmetricKey)
    guard let str = String(data: plaintext, encoding: .utf8) else { throw CryptoKeysError.decryptFailed }
    return str
  }
}

public func buildEcdhAesGcmWireBase64(
  message: Data,
  recipientPublicKey: PublicKey,
  ephemeralPrivateKey: Data,
  nonce: Data
) throws -> String {
  guard nonce.count == aesGcmNonceLength else { throw CryptoKeysError.encryptFailed }
  let bridge = Secp256k1BridgeFactory.shared()
  guard let ephemeralPublicKey = bridge.getPublicKey(privateKey: ephemeralPrivateKey, compressed: true),
        ephemeralPublicKey.count == 33,
        let shared = bridge.getSharedSecret(
          privateKey: ephemeralPrivateKey,
          publicKey: recipientPublicKey.toBuffer(),
          compressed: true
        )
  else {
    throw CryptoKeysError.encryptFailed
  }
  let symmetricKey = deriveEcdhAesGcmSymmetricKey(fromSharedSecret: shared)
  let gcmNonce = try AES.GCM.Nonce(data: nonce)
  let sealed = try AES.GCM.seal(message, using: symmetricKey, nonce: gcmNonce)
  var combined = Data()
  combined.append(encryptionSchemeEcdhAesGcm)
  combined.append(ephemeralPublicKey)
  combined.append(Data(sealed.nonce))
  combined.append(sealed.ciphertext)
  combined.append(sealed.tag)
  return combined.base64EncodedString()
}