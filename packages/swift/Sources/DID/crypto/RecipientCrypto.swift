import Crypto
import Foundation

/// Anonymous ECDH seal for one recipient (fresh ephemeral key + AES-GCM).
/// Does not authenticate a sender — only the recipient private key can open the wire.
public func encryptAnonymousForRecipient(_ message: Data, recipientPublicKey: PublicKey) throws -> String {
  try buildEcdhAesGcmWireBase64(
    message: message,
    recipientPublicKey: recipientPublicKey,
    ephemeralPrivateKey: PrivateKey.randomPrivateKeyBytes(),
    nonce: PrivateKey.randomNonceBytes()
  )
}

public func encryptAnonymousForRecipient(_ message: String, recipientPublicKey: PublicKey) throws -> String {
  try encryptAnonymousForRecipient(Data(message.utf8), recipientPublicKey: recipientPublicKey)
}

public func encryptForRecipient(_ message: Data, recipientPublicKey: PublicKey) throws -> String {
  try encryptAnonymousForRecipient(message, recipientPublicKey: recipientPublicKey)
}

public func encryptForRecipient(_ message: String, recipientPublicKey: PublicKey) throws -> String {
  try encryptAnonymousForRecipient(message, recipientPublicKey: recipientPublicKey)
}

/// Open a UTF-8 text seal; throws on binary plaintext (use `decryptFromSenderToBytes`).
public func decryptFromSender(_ encryptedMessage: String, privateKey: PrivateKey) async throws -> String {
  try await privateKey.decrypt(encryptedMessage)
}

/// Open a seal from `encryptForRecipient` to raw bytes (any plaintext encoding).
public func decryptFromSenderToBytes(_ encryptedMessage: String, privateKey: PrivateKey) async throws -> Data {
  try await privateKey.decryptToBytes(encryptedMessage)
}

/// Recipient material: signing DID, or 33/64/65-byte public key hex (optional `0x`).
public func publicKeyFromRecipientInput(_ input: String) throws -> PublicKey {
  let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
  if trimmed.hasPrefix("did:") {
    return try extractPublicKeyForAuth(trimmed)
  }
  let hex = trimmed.lowercased().hasPrefix("0x") ? String(trimmed.dropFirst(2)) : trimmed
  guard [66, 128, 130].contains(hex.count), hex.allSatisfy(\.isHexDigit), let bytes = Data(hexString: hex) else {
    throw DIDError("CRYPTO_KEYLEN", "Recipient must be a signing DID or public key hex")
  }
  return try PublicKey(bytes)
}

/// Seed material from hex (strings are always hex, parity with JS `normalizeSeed`).
public func normalizeSeed(_ hex: String) throws -> Data {
  guard let bytes = Data(hexString: hex) else {
    throw DIDError("CRYPTO_SEED", "Seed string must be hex")
  }
  return bytes
}

public func normalizeSeed(_ seed: Data) -> Data {
  Data(seed)
}

/// AES-256-GCM key bytes from an ECDH shared secret (parity with JS `deriveEcdhAesGcmKeyFromSharedSecret`).
public func deriveEcdhAesGcmKeyFromSharedSecret(_ sharedSecret: Data, ephemeralPublicKey: Data) throws -> Data {
  guard ephemeralPublicKey.count == 33 else {
    throw DIDError("CRYPTO_ENCRYPT", "ephemeral public key must be 33-byte compressed secp256k1")
  }
  let key = deriveEcdhAesGcmSymmetricKey(fromSharedSecret: sharedSecret, ephemeralPublicKey: ephemeralPublicKey)
  return key.withUnsafeBytes { Data($0) }
}
