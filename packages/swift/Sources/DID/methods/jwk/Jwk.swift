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
  public var kid: String?
}

public let didJwtKeyFragment = "#key-1"
public let challengeSigningPrefix = "TR_CHALLENGE_V1"

public enum JwkError: Error {
  case badType
  case missingX
  case missingY
  case badDid
  case badPublicKey
  case badCoordinates
  case malformed
  case privateKeyMember
}

private func secp256k1Coordinate(_ b64: String) throws -> Data {
  guard let bytes = base64UrlDecode(b64) else { throw JwkError.badCoordinates }
  guard bytes.count == 32 else { throw JwkError.badCoordinates }
  return bytes
}

public func compressedPublicKeyFromJwk(_ jwk: JWK) throws -> Data {
  guard jwk.kty == "EC", jwk.crv == "secp256k1" else { throw JwkError.badType }
  guard !jwk.x.isEmpty else { throw JwkError.missingX }
  let x = try secp256k1Coordinate(jwk.x)
  guard let yB64 = jwk.y, !yB64.isEmpty else { throw JwkError.missingY }
  let y = try secp256k1Coordinate(yB64)
  var uncompressed = Data([0x04])
  uncompressed.append(x)
  uncompressed.append(y)
  let pub = try P256K.Signing.PublicKey(dataRepresentation: uncompressed, format: .uncompressed)
  return pub.dataRepresentation
}

public func parseDidJwk(_ did: String) throws -> JWK {
  guard did.hasPrefix("did:jwk:") else { throw JwkError.badDid }
  let payload = String(did.dropFirst("did:jwk:".count))
  guard payload.count >= 16 else { throw JwkError.badDid }
  guard let data = base64UrlDecode(payload), let jwk = try? JSONDecoder().decode(JWK.self, from: data) else {
    throw JwkError.malformed
  }
  guard jwk.d == nil else { throw JwkError.privateKeyMember }
  guard jwk.kty == "EC", jwk.crv == "secp256k1" else { throw JwkError.badType }
  guard jwk.x.count >= 16 else { throw JwkError.missingX }
  _ = try secp256k1Coordinate(jwk.x)
  if let y = jwk.y { _ = try secp256k1Coordinate(y) }
  return JWK(kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, use: jwk.use, alg: jwk.alg, kid: jwk.kid)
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