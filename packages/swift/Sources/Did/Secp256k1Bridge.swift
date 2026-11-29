import Foundation
import P256K

public protocol Secp256k1Bridge: Sendable {
  func sign(message: Data, privateKey: Data) -> Data?
  func verify(signature: Data, message: Data, publicKey: Data) -> Bool
  func getPublicKey(privateKey: Data, compressed: Bool) -> Data?
  func getSharedSecret(privateKey: Data, publicKey: Data, compressed: Bool) -> Data?
}

public enum Secp256k1BridgeFactory {
  public static func shared() -> any Secp256k1Bridge { LibSecp256k1Bridge.shared }
}

/// Verify ECDSA (ES256K wire) over raw message bytes — `prehash: true`, `lowS: true` parity with JS.
public func verifySecp256k1Signature(signature: Data, message: Data, publicKey: Data) -> Bool {
  Secp256k1BridgeFactory.shared().verify(signature: signature, message: message, publicKey: publicKey)
}

/// libsecp256k1 via P256K — `{ prehash: true, lowS: true }` parity with `@noble/curves`.
final class LibSecp256k1Bridge: Secp256k1Bridge, @unchecked Sendable {
  static let shared = LibSecp256k1Bridge()
  private init() {}

  func sign(message: Data, privateKey: Data) -> Data? {
    guard let key = try? signingKey(privateKey: privateKey) else { return nil }
    return key.signature(for: message).compactRepresentation
  }

  func verify(signature: Data, message: Data, publicKey: Data) -> Bool {
    guard signature.count == 64,
          let pub = try? verificationKey(publicKey: publicKey),
          let sig = try? P256K.Signing.ECDSASignature(compactRepresentation: signature)
    else { return false }
    return pub.isValidSignature(sig, for: message)
  }

  func getPublicKey(privateKey: Data, compressed: Bool) -> Data? {
    guard let key = try? signingKey(privateKey: privateKey, compressed: compressed) else { return nil }
    return compressed ? key.publicKey.dataRepresentation : key.publicKey.uncompressedRepresentation
  }

  func getSharedSecret(privateKey: Data, publicKey: Data, compressed: Bool) -> Data? {
    let format: P256K.Format = compressed ? .compressed : .uncompressed
    guard let priv = try? P256K.KeyAgreement.PrivateKey(dataRepresentation: privateKey, format: format),
          let pub = try? P256K.KeyAgreement.PublicKey(
            dataRepresentation: publicKey,
            format: peerFormat(publicKey, preferred: format)
          )
    else { return nil }
    let secret = priv.sharedSecretFromKeyAgreement(with: pub, format: format)
    return secret.withUnsafeBytes { Data($0) }
  }

  private func signingKey(privateKey: Data, compressed: Bool = false) throws -> P256K.Signing.PrivateKey {
    let format: P256K.Format = compressed ? .compressed : .uncompressed
    return try P256K.Signing.PrivateKey(dataRepresentation: privateKey, format: format)
  }

  private func verificationKey(publicKey: Data) throws -> P256K.Signing.PublicKey {
    try P256K.Signing.PublicKey(dataRepresentation: publicKey, format: peerFormat(publicKey, preferred: .uncompressed))
  }

  private func peerFormat(_ publicKey: Data, preferred: P256K.Format) -> P256K.Format {
    switch publicKey.count {
    case 33: return .compressed
    case 65: return .uncompressed
    default: return preferred
    }
  }
}