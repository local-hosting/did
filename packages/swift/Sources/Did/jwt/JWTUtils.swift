import Foundation

public struct JWTVerificationResult: Sendable {
  public var valid: Bool
  public var payload: [String: Any]?
  public var error: String?
  public var did: String?

  public init(valid: Bool, payload: [String: Any]? = nil, error: String? = nil, did: String? = nil) {
    self.valid = valid
    self.payload = payload
    self.error = error
    self.did = did
  }
}

public enum JWTUtils {
  public static let defaultJWTRefreshLeadSeconds: TimeInterval = 1800

  private static func base64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private static func base64UrlDecode(_ string: String) -> Data? {
    var base64 = string
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let remainder = base64.count % 4
    if remainder > 0 { base64 += String(repeating: "=", count: 4 - remainder) }
    return Data(base64Encoded: base64)
  }

  public static func jwtExpirationDate(_ jwt: String) -> Date? {
    guard let exp = jwtExpirationUnix(jwt) else { return nil }
    return Date(timeIntervalSince1970: TimeInterval(exp))
  }

  public static func jwtExpirationUnix(_ jwt: String) -> Int? {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3,
          let payloadData = base64UrlDecode(String(parts[1])),
          let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
          let exp = payload["exp"] as? Int,
          exp > 0
    else { return nil }
    return exp
  }

  public static func isJWTExpired(_ jwt: String, leewaySeconds: TimeInterval = 0) -> Bool {
    guard let exp = jwtExpirationDate(jwt) else { return true }
    return Date().addingTimeInterval(leewaySeconds) >= exp
  }

  public static func createJWT(
    did: String,
    privateKey: PrivateKey,
    audience: String,
    issuer: String? = nil,
    expiresIn: TimeInterval = 3600
  ) async throws -> String {
    let iss = issuer ?? did
    guard iss == did else {
      throw JWTError.subjectIssuerMismatch
    }
    let headerJSON = "{\"alg\":\"ES256K\",\"typ\":\"JWT\",\"kid\":\"\(did)\(didJwtKeyFragment)\"}"
    let now = Int(Date().timeIntervalSince1970)
    let exp = now + Int(expiresIn)
    let jti = UUID().uuidString
  let payloadJSON =
      "{\"iss\":\"\(iss)\",\"sub\":\"\(did)\",\"aud\":\"\(audience)\",\"iat\":\(now),\"exp\":\(exp),\"jti\":\"\(jti)\",\"did\":\"\(did)\"}"
    guard let headerData = headerJSON.data(using: .utf8),
          let payloadData = payloadJSON.data(using: .utf8)
    else { throw JWTError.encodeFailed }
    let unsigned = "\(base64UrlEncode(headerData)).\(base64UrlEncode(payloadData))"
    guard let unsignedData = unsigned.data(using: .utf8) else { throw JWTError.encodeFailed }
    let sigHex = try await privateKey.signMessage(unsignedData)
    guard let sig = Data(hexString: sigHex) else { throw JWTError.signFailed }
    return "\(unsigned).\(base64UrlEncode(sig))"
  }

  public static func verifyJWT(_ jwt: String, publicKey: PublicKey) async -> JWTVerificationResult {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3 else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT format")
    }
    let headerB64 = String(parts[0])
    let payloadB64 = String(parts[1])
    let signatureB64 = String(parts[2])
    guard let headerData = base64UrlDecode(headerB64),
          let header = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
          let payloadData = base64UrlDecode(payloadB64),
          let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any]
    else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT header or payload")
    }
    if let shape = validateJwtWireShape(header: header, payload: payload) {
      return shape
    }
    let unsigned = "\(headerB64).\(payloadB64)"
    guard let unsignedData = unsigned.data(using: .utf8),
          let signature = base64UrlDecode(signatureB64)
    else {
      return JWTVerificationResult(valid: false, error: "Invalid signature encoding")
    }
    let sigHex = signature.map { String(format: "%02hhx", $0) }.joined()
    let ok = await publicKey.verifyMessage(signatureHex: sigHex, message: unsignedData)
    return JWTVerificationResult(valid: ok, payload: ok ? payload : nil, error: ok ? nil : "Invalid JWT signature")
  }

  private static func validateJwtWireShape(
    header: [String: Any],
    payload: [String: Any]
  ) -> JWTVerificationResult? {
    guard let alg = header["alg"] as? String, alg == "ES256K" else {
      return JWTVerificationResult(valid: false, error: "Unsupported algorithm. Only ES256K is supported")
    }
    if let typ = header["typ"] as? String, typ != "JWT" {
      return JWTVerificationResult(valid: false, error: "Unsupported JWT typ")
    }
    guard let sub = payload["sub"] as? String, !sub.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include sub")
    }
    guard let aud = payload["aud"] as? String, !aud.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include aud")
    }
    guard let exp = payload["exp"] as? Int, exp > 0 else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include exp")
    }
    guard let iss = payload["iss"] as? String, !iss.isEmpty, iss == sub else {
      return JWTVerificationResult(valid: false, error: "JWT iss must equal sub")
    }
    let now = Int(Date().timeIntervalSince1970)
    if exp < now {
      return JWTVerificationResult(valid: false, error: "Token expired")
    }
    return nil
  }
}

public enum JWTError: Error {
  case subjectIssuerMismatch
  case encodeFailed
  case signFailed
}