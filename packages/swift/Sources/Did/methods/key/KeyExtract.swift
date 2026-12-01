import Foundation

/** Max base58btc body length after multibase `z` (parity with JS MAX_SIGNING_MULTIBASE_BODY_LEN). */
public let maxSigningMultibaseBodyLen = 140

public func publicKeyFromMultibaseBody(_ keyString: String) throws -> PublicKey {
  guard keyString.hasPrefix("z") || keyString.hasPrefix("Z") else {
    throw CryptoKeysError.invalidPublicKey
  }
  let base58String = String(keyString.dropFirst())
  guard base58String.count <= maxSigningMultibaseBodyLen else {
    throw CryptoKeysError.invalidPublicKey
  }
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
