#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation
#if canImport(Security)
import Security
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

public enum CryptoKeysError: Error {
  case seedTooShort
  case derivationFailed
  case invalidPrivateKey
  case invalidPublicKey
  case encryptFailed
  case decryptFailed
  case emptyCiphertext
}

/// Encryption scheme id: ECDH (secp256k1) + AES-256-GCM.
public let encryptionSchemeEcdhAesGcm: UInt8 = 0x01
private let aesGcmNonceLength = 12

/// Derive AES-GCM key; binds compressed ephemeral pubkey into HKDF info (parity with JS).
public func deriveEcdhAesGcmSymmetricKey(
  fromSharedSecret shared: Data,
  ephemeralPublicKey: Data
) -> SymmetricKey {
  precondition(ephemeralPublicKey.count == 33, "ephemeral public key must be 33-byte compressed")
  let ikm = shared.count > 1 ? shared.dropFirst() : shared
  var info = ecdhAesGcmHkdfInfoData()
  info.append(ephemeralPublicKey)
  return HKDF<SHA256>.deriveKey(
    inputKeyMaterial: SymmetricKey(data: ikm),
    salt: ecdhAesGcmHkdfSaltData(),
    info: info,
    outputByteCount: 32
  )
}

public final class PublicKey: @unchecked Sendable {
  private let key: Data

  public init(_ key: Data) throws {
    // Copy so slices (non-zero startIndex) are safe to index from 0.
    let normalized = Data(key)
    try Self.validate(normalized)
    self.key = normalized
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

public final class PrivateKey: @unchecked Sendable, CustomReflectable {
  private let key: Data

  public init(_ key: Data) throws {
    guard key.count == 32, key.contains(where: { $0 != 0 }) else {
      throw CryptoKeysError.invalidPrivateKey
    }
    self.key = Data(key)
  }

  /// Redacted mirror so `dump()` / playgrounds never print key bytes.
  public var customMirror: Mirror {
    Mirror(self, children: ["PrivateKey": "[redacted]"], displayStyle: .class)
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

  /// Encrypt for a recipient (ECDH secp256k1 + AES-256-GCM). Wire output is base64.
  public func encrypt(message: Data, recipientPublicKey: PublicKey) throws -> String {
    let ephemeral = try Self.randomPrivateKeyBytes()
    let nonce = try Self.randomNonceBytes()
    return try encrypt(
      message: message,
      recipientPublicKey: recipientPublicKey,
      ephemeralPrivateKey: ephemeral,
      nonce: nonce
    )
  }

  /// Encrypt UTF-8 text for a recipient.
  public func encrypt(message: String, recipientPublicKey: PublicKey) throws -> String {
    try encrypt(message: Data(message.utf8), recipientPublicKey: recipientPublicKey)
  }

  /// Same as `encrypt(message:recipientPublicKey:)` — naming parity with JS `encryptForRecipient`.
  public func encryptForRecipient(message: Data, recipientPublicKey: PublicKey) throws -> String {
    try encrypt(message: message, recipientPublicKey: recipientPublicKey)
  }

  /// Deterministic wire (fixed ephemeral + nonce) for golden vectors and tests.
  @_spi(Testing)
  public func encrypt(
    message: Data,
    recipientPublicKey: PublicKey,
    ephemeralPrivateKey: Data,
    nonce: Data
  ) throws -> String {
    try buildEcdhAesGcmWireBase64(
      message: message,
      recipientPublicKey: recipientPublicKey,
      ephemeralPrivateKey: ephemeralPrivateKey,
      nonce: nonce
    )
  }

  public func decryptFromSender(_ encryptedMessage: String) async throws -> String {
    try await decrypt(encryptedMessage)
  }

  static func randomPrivateKeyBytes() throws -> Data {
    for _ in 0..<64 {
      let candidate = secureRandomBytes(length: 32)
      if (try? PrivateKey(candidate)) != nil {
        return candidate
      }
    }
    throw CryptoKeysError.encryptFailed
  }

  static func randomNonceBytes() throws -> Data {
    let nonce = secureRandomBytes(length: aesGcmNonceLength)
    guard nonce.count == aesGcmNonceLength else { throw CryptoKeysError.encryptFailed }
    return nonce
  }

  private static func secureRandomBytes(length: Int) -> Data {
    didSecureRandomBytes(length)
  }

  /// Decrypt a UTF-8 text message. Throws on binary plaintext — use `decryptToBytes(_:)`.
  public func decrypt(_ encryptedMessage: String) async throws -> String {
    let plaintext = try await decryptToBytes(encryptedMessage)
    guard let text = String(data: plaintext, encoding: .utf8) else { throw CryptoKeysError.decryptFailed }
    return text
  }

  /// Decrypt a message to raw bytes (any plaintext encoding).
  public func decryptToBytes(_ encryptedMessage: String) async throws -> Data {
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
    let prefix = ephemeralPublicKey[ephemeralPublicKey.startIndex]
    guard prefix == 0x02 || prefix == 0x03 else { throw CryptoKeysError.decryptFailed }
    let nonceBytes = combined.subdata(in: (1 + 33)..<(1 + 33 + aesGcmNonceLength))
    let ciphertextAndTag = combined.dropFirst(1 + 33 + aesGcmNonceLength)
    guard let shared = Secp256k1BridgeFactory.shared().getSharedSecret(
      privateKey: key,
      publicKey: ephemeralPublicKey,
      compressed: true
    ) else {
      throw CryptoKeysError.decryptFailed
    }
    let symmetricKey = deriveEcdhAesGcmSymmetricKey(
      fromSharedSecret: shared,
      ephemeralPublicKey: ephemeralPublicKey
    )
    guard let nonce = try? AES.GCM.Nonce(data: nonceBytes) else { throw CryptoKeysError.decryptFailed }
    let sealed = try AES.GCM.SealedBox(
      nonce: nonce,
      ciphertext: ciphertextAndTag.dropLast(16),
      tag: ciphertextAndTag.suffix(16)
    )
    return try AES.GCM.open(sealed, using: symmetricKey, authenticating: ephemeralPublicKey)
  }
}

/// Deterministic ECDH wire builder for golden vectors — import via `@_spi(Testing)`.
@_spi(Testing)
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
  let symmetricKey = deriveEcdhAesGcmSymmetricKey(
    fromSharedSecret: shared,
    ephemeralPublicKey: ephemeralPublicKey
  )
  let gcmNonce = try AES.GCM.Nonce(data: nonce)
  let sealed = try AES.GCM.seal(
    message,
    using: symmetricKey,
    nonce: gcmNonce,
    authenticating: ephemeralPublicKey
  )
  var combined = Data()
  combined.append(encryptionSchemeEcdhAesGcm)
  combined.append(ephemeralPublicKey)
  combined.append(Data(sealed.nonce))
  combined.append(sealed.ciphertext)
  combined.append(sealed.tag)
  return combined.base64EncodedString()
}

/// Cryptographically secure random bytes. Never falls back to an insecure RNG.
public func generateSecureRandom(_ count: Int) -> Data {
  precondition(count > 0 && count <= 65536, "Random bytes length must be an integer from 1 to 65536")
  return didSecureRandomBytes(count)
}

func didSecureRandomBytes(_ count: Int) -> Data {
  precondition(count > 0)
  var bytes = Data(count: count)
  let filled = bytes.withUnsafeMutableBytes { buf -> Bool in
    guard let base = buf.baseAddress else { return false }
    #if canImport(Security)
    return SecRandomCopyBytes(kSecRandomDefault, count, base) == errSecSuccess
    #else
    return fillUrandom(base, count)
    #endif
  }
  precondition(filled, "secure random failed")
  return bytes
}

#if !canImport(Security)
private func fillUrandom(_ dest: UnsafeMutableRawPointer, _ count: Int) -> Bool {
  let fd = open("/dev/urandom", O_RDONLY)
  guard fd >= 0 else { return false }
  defer { _ = close(fd) }
  var filled = 0
  while filled < count {
    let n = read(fd, dest.advanced(by: filled), count - filled)
    if n <= 0 { return false }
    filled += n
  }
  return true
}
#endif