import Foundation

public func extractPublicKeyForAuth(_ did: String) throws -> PublicKey {
  if did.hasPrefix("did:key:") {
    guard let buf = extractPublicKeyFromDidKeySync(did) else {
      throw CryptoKeysError.invalidPublicKey
    }
    return try PublicKey(buf)
  }
  if did.hasPrefix("did:jwk:") {
    return try jwkToPublicKey(parseDidJwk(did))
  }
  if let parsed = parseEntitySigningDid(did) {
    return try publicKeyFromMultibaseBody(parsed.multibaseKey)
  }
  throw CryptoKeysError.invalidPublicKey
}

public func tryExtractSigningPublicKeyHex(_ did: String) -> String? {
  do {
    return try extractPublicKeyForAuth(did).toHex()
  } catch {
    return nil
  }
}