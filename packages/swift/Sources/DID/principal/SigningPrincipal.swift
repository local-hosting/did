import Foundation

/// Portable signing principal: entity kind, entity-signing DID, and secp256k1 keys.
/// No product lifecycle events, locker KDF, or mnemonic word lists.
public struct SigningPrincipal: Sendable {
  public let kind: String
  public let did: String
  public let publicKey: PublicKey
  public let privateKey: PrivateKey

  public init(kind: String, did: String, publicKey: PublicKey, privateKey: PrivateKey) {
    self.kind = kind
    self.did = did
    self.publicKey = publicKey
    self.privateKey = privateKey
  }
}

public enum SigningPrincipalError: Error, Sendable {
  case unregisteredEntityKind(String)
}

private func registeredEntityMethod(_ kind: String) throws -> String {
  let method = parseEntityMethodName(kind) ?? kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  guard getEntitySigningRegistry().methods.contains(method) else {
    throw SigningPrincipalError.unregisteredEntityKind(kind)
  }
  return method
}

/// Entity-signing DID for a public key (`did:<kind>:z…`). Kind must be registered.
public func entitySigningDidFromPublicKey(_ publicKey: PublicKey, kind: String) throws -> String {
  let method = try registeredEntityMethod(kind)
  let multibase = try multibaseKeyIdFromPublicKey(publicKey)
  return formatEntityDidUri(kind: method, multibaseKeyId: multibase)
}

public func generateKeysFromSeed(
  _ seed: Data,
  entityKind: String,
  hkdfOptions: SigningKeyHkdfOptions? = nil
) throws -> (privateKey: PrivateKey, publicKey: PublicKey) {
  let privateKeyData = try deriveSigningPrivateKeyFromSeed(seed, entityKind: entityKind, hkdfOptions: hkdfOptions)
  let privateKey = try PrivateKey(privateKeyData)
  let publicKey = try privateKey.toPublicKey()
  return (privateKey: privateKey, publicKey: publicKey)
}

/// Mint a signing principal from BIP39 (or equivalent) seed material and a registered entity kind.
public func createSigningPrincipalFromSeed(
  _ seed: Data,
  kind: String,
  hkdfOptions: SigningKeyHkdfOptions? = nil
) throws -> SigningPrincipal {
  let method = try registeredEntityMethod(kind)
  let keys = try generateKeysFromSeed(seed, entityKind: method, hkdfOptions: hkdfOptions)
  let did = try entitySigningDidFromPublicKey(keys.publicKey, kind: method)
  return SigningPrincipal(kind: method, did: did, publicKey: keys.publicKey, privateKey: keys.privateKey)
}

public func createSigningPrincipalFromKeys(
  kind: String,
  privateKey: PrivateKey,
  publicKey: PublicKey,
  did: String
) -> SigningPrincipal {
  SigningPrincipal(kind: kind, did: did, publicKey: publicKey, privateKey: privateKey)
}
