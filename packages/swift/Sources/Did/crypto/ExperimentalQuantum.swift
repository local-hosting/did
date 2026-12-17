#if compiler(>=6.2)
import CryptoKit
import Foundation

private let quantumSalt = Data("did.experimental.quantum.v1".utf8)
private let quantumDidDomain = Data("did.experimental.quantum.v1.identity\0".utf8)
private let quantumBindingDomain = Data("did.experimental.quantum.v1.binding\0".utf8)
private let quantumSignatureDomain = Data("did.experimental.quantum.v1.signature\0".utf8)
private let quantumHpkeInfo = Data("did.experimental.quantum.v1.hpke".utf8)
private let quantumSuite = "xwing-hkdf-sha256-aes256gcm-v1"

public enum QuantumError: Error {
  case invalidSeed
  case invalidFormat(String)
  case invalidIdentity
  case unsupportedSuiteOrRecipient
}

public struct QuantumSignature: Codable, Sendable {
  public let ed25519: String
  public let mlDsa65: String

  public init(ed25519: String, mlDsa65: String) {
    self.ed25519 = ed25519
    self.mlDsa65 = mlDsa65
  }
}

public struct QuantumPublicIdentity: Codable, Sendable {
  public let did: String
  public let ed25519: String
  public let mlDsa65: String
  public let xWing: String
  public let binding: QuantumSignature

  public init(did: String, ed25519: String, mlDsa65: String, xWing: String, binding: QuantumSignature) {
    self.did = did
    self.ed25519 = ed25519
    self.mlDsa65 = mlDsa65
    self.xWing = xWing
    self.binding = binding
  }
}

public let quantumSignatureAlgorithm = "ed25519+ml-dsa-65-v1"

/// A hybrid signer that need not expose its private keys.
public protocol QuantumSigner {
  var algorithm: String { get }
  var publicIdentity: QuantumPublicIdentity { get }
  func sign(_ message: Data) throws -> QuantumSignature
}

public struct QuantumCiphertext: Codable, Sendable {
  public let suite: String
  public let recipient: String
  public let enc: String
  public let ciphertext: String

  public init(suite: String, recipient: String, enc: String, ciphertext: String) {
    self.suite = suite
    self.recipient = recipient
    self.enc = enc
    self.ciphertext = ciphertext
  }
}

private func quantumDecode(_ string: String, length: Int?, label: String) throws -> Data {
  if let length, string.utf8.count > (length * 4 + 2) / 3 {
    throw QuantumError.invalidFormat(label)
  }
  guard let decoded = base64UrlDecode(string), base64UrlEncode(decoded) == string,
        length == nil || decoded.count == length else {
    throw QuantumError.invalidFormat(label)
  }
  return decoded
}

private func quantumDid(_ ed: Data, _ dsa: Data) -> String {
  let digest = Data(SHA256.hash(data: quantumDidDomain + ed + dsa))
  return "did:quant:z\(digest.base58EncodedString())"
}

private func quantumBindingMessage(_ did: String, _ kem: Data) -> Data {
  quantumBindingDomain + Data(did.utf8) + kem
}

@available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
private func quantumVerifyBoth(
  ed: Data, dsa: Data, message: Data, signature: QuantumSignature
) throws -> Bool {
  let edKey = try Curve25519.Signing.PublicKey(rawRepresentation: ed)
  let dsaKey = try MLDSA65.PublicKey(rawRepresentation: dsa)
  let edSignature = try quantumDecode(signature.ed25519, length: 64, label: "Ed25519 signature")
  let dsaSignature = try quantumDecode(signature.mlDsa65, length: 3309, label: "ML-DSA-65 signature")
  return edKey.isValidSignature(edSignature, for: message) &&
    dsaKey.isValidSignature(dsaSignature, for: message)
}

@available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
public func verifyQuantumIdentity(_ identity: QuantumPublicIdentity, expectedDid: String) throws -> Bool {
  let ed = try quantumDecode(identity.ed25519, length: 32, label: "Ed25519 public key")
  let dsa = try quantumDecode(identity.mlDsa65, length: 1952, label: "ML-DSA-65 public key")
  let kem = try quantumDecode(identity.xWing, length: 1216, label: "X-Wing public key")
  guard identity.did == expectedDid, quantumDid(ed, dsa) == expectedDid else { return false }
  return try quantumVerifyBoth(ed: ed, dsa: dsa, message: quantumBindingMessage(expectedDid, kem), signature: identity.binding)
}

@available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
public func verifyQuantumSignature(
  _ identity: QuantumPublicIdentity, expectedDid: String, message: Data, signature: QuantumSignature
) throws -> Bool {
  guard try verifyQuantumIdentity(identity, expectedDid: expectedDid) else { return false }
  return try quantumVerifyBoth(
    ed: quantumDecode(identity.ed25519, length: 32, label: "Ed25519 public key"),
    dsa: quantumDecode(identity.mlDsa65, length: 1952, label: "ML-DSA-65 public key"),
    message: quantumSignatureDomain + message, signature: signature
  )
}

/// Experimental profile, not yet independently reviewed.
@available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
public final class QuantumIdentity: CustomReflectable, QuantumSigner {
  public var algorithm: String { quantumSignatureAlgorithm }
  public let publicIdentity: QuantumPublicIdentity
  private let ed: Curve25519.Signing.PrivateKey
  private let dsa: MLDSA65.PrivateKey
  private let kem: XWingMLKEM768X25519.PrivateKey

  public var customMirror: Mirror {
    Mirror(self, children: ["QuantumIdentity": "[redacted]"], displayStyle: .class)
  }

  public init(seed: Data) throws {
    guard seed.count == 64 else { throw QuantumError.invalidSeed }
    func derive(_ label: String) -> Data {
      let key = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: SymmetricKey(data: seed), salt: quantumSalt,
        info: Data(label.utf8), outputByteCount: 32
      )
      return key.withUnsafeBytes { Data($0) }
    }
    let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: derive("ed25519"))
    let dsa = try MLDSA65.PrivateKey(seedRepresentation: derive("ml-dsa-65"), publicKey: nil)
    let kem = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: derive("xwing"), publicKey: nil)
    let edPublic = ed.publicKey.rawRepresentation
    let dsaPublic = dsa.publicKey.rawRepresentation
    let kemPublic = kem.publicKey.rawRepresentation
    let did = quantumDid(edPublic, dsaPublic)
    let message = quantumBindingMessage(did, kemPublic)
    self.ed = ed
    self.dsa = dsa
    self.kem = kem
    self.publicIdentity = QuantumPublicIdentity(
      did: did, ed25519: base64UrlEncode(edPublic), mlDsa65: base64UrlEncode(dsaPublic),
      xWing: base64UrlEncode(kemPublic),
      binding: QuantumSignature(
        ed25519: base64UrlEncode(try ed.signature(for: message)),
        mlDsa65: base64UrlEncode(try dsa.signature(for: message))
      )
    )
  }

  public func sign(_ message: Data) throws -> QuantumSignature {
    let payload = quantumSignatureDomain + message
    return QuantumSignature(
      ed25519: base64UrlEncode(try ed.signature(for: payload)),
      mlDsa65: base64UrlEncode(try dsa.signature(for: payload))
    )
  }

  public func decrypt(_ envelope: QuantumCiphertext) throws -> Data {
    guard envelope.suite == quantumSuite, envelope.recipient == publicIdentity.did else {
      throw QuantumError.unsupportedSuiteOrRecipient
    }
    let enc = try quantumDecode(envelope.enc, length: 1120, label: "encapsulation")
    let ciphertext = try quantumDecode(envelope.ciphertext, length: nil, label: "ciphertext")
    guard ciphertext.count >= 16 else { throw QuantumError.invalidFormat("ciphertext") }
    var recipient = try HPKE.Recipient(
      privateKey: kem, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
      info: quantumHpkeInfo, encapsulatedKey: enc
    )
    return try recipient.open(ciphertext, authenticating: Data(envelope.recipient.utf8))
  }
}

/// Anonymous encryption; authenticate the sender separately.
@available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
public func encryptQuantum(
  _ identity: QuantumPublicIdentity, expectedDid: String, plaintext: Data
) throws -> QuantumCiphertext {
  guard try verifyQuantumIdentity(identity, expectedDid: expectedDid) else { throw QuantumError.invalidIdentity }
  let publicKey = try XWingMLKEM768X25519.PublicKey(
    rawRepresentation: quantumDecode(identity.xWing, length: 1216, label: "X-Wing public key")
  )
  var sender = try HPKE.Sender(
    recipientKey: publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: quantumHpkeInfo
  )
  let encrypted = try sender.seal(plaintext, authenticating: Data(expectedDid.utf8))
  return QuantumCiphertext(
    suite: quantumSuite, recipient: expectedDid, enc: base64UrlEncode(sender.encapsulatedKey),
    ciphertext: base64UrlEncode(encrypted)
  )
}
#endif
