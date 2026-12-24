import Foundation
import P256K

public struct JWK: Codable, Sendable, Equatable {
  public var kty: String
  public var crv: String
  public var x: String
  public var y: String?
  public var d: String?
  public var use: String?
  public var alg: String?
}

public let didJwtKeyFragment = "#key-1"
public let challengeSigningPrefix = "TR_CHALLENGE_V1"

public enum JwkError: Error {
  case badType
  case missingX
  case missingY
  case badDid
  case badPublicKey
}

public func compressedPublicKeyFromJwk(_ jwk: JWK) throws -> Data {
  guard jwk.kty == "EC", jwk.crv == "secp256k1" else { throw JwkError.badType }
  guard let x = base64UrlDecode(jwk.x) else { throw JwkError.missingX }
  guard let yB64 = jwk.y, let y = base64UrlDecode(yB64) else { throw JwkError.missingY }
  var uncompressed = Data([0x04])
  uncompressed.append(x)
  uncompressed.append(y)
  let pub = try P256K.Signing.PublicKey(dataRepresentation: uncompressed, format: .uncompressed)
  return pub.dataRepresentation
}

public func parseDidJwk(_ did: String) throws -> JWK {
  guard did.hasPrefix("did:jwk:") else { throw JwkError.badDid }
  let payload = String(did.dropFirst("did:jwk:".count))
  guard payload.count >= 16, let data = base64UrlDecode(payload) else { throw JwkError.badDid }
  let jwk = try JSONDecoder().decode(JWK.self, from: data)
  guard jwk.kty == "EC", jwk.crv == "secp256k1" else { throw JwkError.badType }
  guard jwk.x.count >= 16 else { throw JwkError.missingX }
  return jwk
}

public func publicKeyToJwk(_ publicKey: PublicKey) throws -> JWK {
  let buf = publicKey.toBuffer()
  guard buf.count == 65, buf[0] == 0x04 else { throw JwkError.badPublicKey }
  return JWK(
    kty: "EC",
    crv: "secp256k1",
    x: base64UrlEncode(buf.subdata(in: 1..<33)),
    y: base64UrlEncode(buf.subdata(in: 33..<65)),
    use: "sig",
    alg: "ES256K"
  )
}

public func encodeDidJwkFromPublicKey(_ publicKey: PublicKey) throws -> String {
  let jwk = try publicKeyToJwk(publicKey)
  let json = try JSONEncoder().encode(jwk)
  return "did:jwk:\(base64UrlEncode(json))"
}

public func jwkToPublicKey(_ jwk: JWK) throws -> PublicKey {
  let compressed = try compressedPublicKeyFromJwk(jwk)
  return try PublicKey(compressed)
}

public func isDidJwkString(_ did: String) -> Bool {
  did.hasPrefix("did:jwk:")
}