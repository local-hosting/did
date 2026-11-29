import Foundation

public func publicKeyFromMultibaseBody(_ keyString: String) throws -> PublicKey {
  let base58String = keyString.hasPrefix("z") ? String(keyString.dropFirst()) : keyString
  guard let decoded = Data(base58Encoded: base58String) else {
    throw CryptoKeysError.invalidPublicKey
  }
  let raw = try removeMulticodecPrefix(decoded)
  guard raw.count == 33 || raw.count == 65 else {
    throw CryptoKeysError.invalidPublicKey
  }
  return try PublicKey(raw)
}

public func extractPublicKeyFromDidKeySync(_ did: String) -> Data? {
  guard did.hasPrefix("did:key:") else { return nil }
  let keyString = String(did.dropFirst("did:key:".count))
  return try? publicKeyFromMultibaseBody(keyString).toBuffer()
}