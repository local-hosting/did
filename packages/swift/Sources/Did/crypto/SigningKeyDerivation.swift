import CryptoKit
import Foundation

public let entitySigningKeyHkdfSaltV1 = "identity.bip39-to-secp256k1-signing.hkdf-salt.v1"

public struct SigningKeyHkdfOptions {
  public var salt: String?
  public var info: String?
  public init(salt: String? = nil, info: String? = nil) {
    self.salt = salt
    self.info = info
  }
}

public func defaultSigningKeyHkdfInfoV1(kind: String, prefix: String = "identity.signing.v1") -> String {
  let normalized = kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  precondition(!normalized.isEmpty, "signing kind required for HKDF info")
  return "\(prefix).\(normalized)"
}

func resolveSigningKeyHkdfInfo(
  kind: String,
  registry: EntitySigningRegistry,
  options: SigningKeyHkdfOptions?
) -> (salt: String, info: String) {
  let registrySalt = registry.hkdfSaltV1?.isEmpty == false
    ? registry.hkdfSaltV1!
    : entitySigningKeyHkdfSaltV1
  if let info = options?.info {
    precondition(!info.isEmpty, "HKDF info must be non-empty")
    return (options?.salt ?? registrySalt, info)
  }
  let info = registry.hkdfInfoV1[kind] ?? defaultSigningKeyHkdfInfoV1(kind: kind)
  precondition(!info.isEmpty, "HKDF info must be non-empty")
  return (options?.salt ?? registrySalt, info)
}

private func isValidSecretKey(_ key: Data) -> Bool {
  guard key.count == 32, key.contains(where: { $0 != 0 }) else { return false }
  return Secp256k1BridgeFactory.shared().getPublicKey(privateKey: key, compressed: false) != nil
}

public func deriveSigningPrivateKeyFromSeed(
  _ seed: Data,
  entityKind: String,
  hkdfOptions: SigningKeyHkdfOptions? = nil
) throws -> Data {
  guard seed.count >= 32 else {
    throw CryptoKeysError.seedTooShort
  }
  let registry = getEntitySigningRegistry()
  let resolved = resolveSigningKeyHkdfInfo(kind: entityKind, registry: registry, options: hkdfOptions)
  let saltData = Data(resolved.salt.utf8)
  var infoData = Data(resolved.info.utf8)
  for attempt in 0..<8 {
    let derived = HKDF<CryptoKit.SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: seed),
      salt: saltData,
      info: infoData,
      outputByteCount: 32
    )
    let bytes = derived.withUnsafeBytes { Data($0.bindMemory(to: UInt8.self)) }
    if isValidSecretKey(bytes) {
      return bytes
    }
    let digest = CryptoKit.SHA256.hash(data: infoData + Data([UInt8(attempt)]))
    infoData = Data(digest)
  }
  throw CryptoKeysError.derivationFailed
}