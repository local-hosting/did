import Foundation

public struct JWTVerificationResult: Sendable {
  public var valid: Bool
  public var payload: [String: JSONValue]?
  public var error: String?
  public var did: String?

  public init(valid: Bool, payload: [String: JSONValue]? = nil, error: String? = nil, did: String? = nil) {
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

  public static func isJWTExpiredOrNearExpiry(
    _ jwt: String,
    refreshLeadSeconds: TimeInterval = defaultJWTRefreshLeadSeconds
  ) -> Bool {
    guard let exp = jwtExpirationDate(jwt) else { return true }
    return Date().addingTimeInterval(refreshLeadSeconds) >= exp
  }

  public struct ChallengeContext: Sendable {
    public var purpose: String
    public var hostUrl: String?
    public var userDid: String?
    public var nonce: String
    public var additionalFields: [String: String]?

    public init(
      purpose: String = "Authentication Challenge",
      hostUrl: String? = nil,
      userDid: String? = nil,
      nonce: String,
      additionalFields: [String: String]? = nil
    ) {
      self.purpose = purpose
      self.hostUrl = hostUrl
      self.userDid = userDid
      self.nonce = nonce
      self.additionalFields = additionalFields
    }
  }

  public static func generateChallengeMessage(context: ChallengeContext) throws -> String {
    try assertChallengeFieldSafe(label: "purpose", value: context.purpose)
    try assertChallengeFieldSafe(label: "nonce", value: context.nonce)

    var parts = [challengeSigningPrefix, context.purpose]
    if let host = context.hostUrl, !host.isEmpty {
      try assertChallengeFieldSafe(label: "hostUrl", value: host)
      parts.append("Host: \(host)")
    }
    if let user = context.userDid, !user.isEmpty {
      try assertChallengeFieldSafe(label: "userDid", value: user)
      parts.append("User: \(user)")
    }
    if let additional = context.additionalFields {
      for (key, value) in additional.sorted(by: { $0.key < $1.key }) {
        try assertChallengeFieldSafe(label: "additionalFields key (\(key))", value: key)
        try assertChallengeFieldSafe(label: "additionalFields[\(key)]", value: value)
        parts.append("\(key): \(value)")
      }
    }
    parts.append("Nonce: \(context.nonce)")
    return parts.joined(separator: "\n")
  }

  public static func generateChallengeNonce() -> String {
    var bytes = [UInt8](repeating: 0, count: 10)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    let ms = Int64(Date().timeIntervalSince1970 * 1000)
    return "\(ms)-\(Data(bytes).hexString)"
  }

  private static func assertChallengeFieldSafe(label: String, value: String) throws {
    if value.contains("\r") || value.contains("\n") {
      throw JWTError.challengeFieldUnsafe(label)
    }
  }

  public static func createJWT(
    did: String,
    privateKey: PrivateKey,
    audience: String,
    issuer: String? = nil,
    expiresIn: TimeInterval = 3600,
    additionalClaims: [String: Any] = [:],
    includeKidInHeader: Bool = true
  ) async throws -> String {
    let iss = issuer ?? did
    guard iss == did else {
      throw JWTError.subjectIssuerMismatch
    }

    var header: [String: Any] = ["alg": "ES256K", "typ": "JWT"]
    if includeKidInHeader {
      header["kid"] = "\(did)\(didJwtKeyFragment)"
    }

    let payload = buildJwtPayload(
      did: did,
      iss: iss,
      audience: audience,
      expiresIn: expiresIn,
      additionalClaims: additionalClaims
    )

    guard let headerData = try? JSONSerialization.data(withJSONObject: header),
          let payloadData = try? JSONSerialization.data(withJSONObject: payload)
    else { throw JWTError.encodeFailed }

    let headerB64 = base64UrlEncode(headerData)
    let payloadB64 = base64UrlEncode(payloadData)
    let unsigned = "\(headerB64).\(payloadB64)"
    guard let unsignedData = unsigned.data(using: .utf8) else { throw JWTError.encodeFailed }
    let sigHex = try await privateKey.signMessage(unsignedData)
    guard let sig = Data(hexString: sigHex) else { throw JWTError.signFailed }
    return "\(unsigned).\(base64UrlEncode(sig))"
  }

  /// Decode payload and run shape checks (no signature verification).
  public static func parseJWT(_ jwt: String) -> JWTVerificationResult {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3 else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT format")
    }
    let headerB64 = String(parts[0])
    let payloadB64 = String(parts[1])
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
    let did = (payload["did"] as? String) ?? (payload["sub"] as? String)
    guard let payloadJSON = jwtJSONDictionary(from: payload) else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT payload encoding")
    }
    return JWTVerificationResult(valid: true, payload: payloadJSON, did: did)
  }

  private static func buildJwtPayload(
    did: String,
    iss: String,
    audience: String,
    expiresIn: TimeInterval,
    additionalClaims: [String: Any]
  ) -> [String: Any] {
    let now = Int(Date().timeIntervalSince1970)
    let exp = now + Int(expiresIn)
    var claims = additionalClaims
    for key in ["iss", "sub", "aud", "iat", "exp", "jti", "did"] {
      claims.removeValue(forKey: key)
    }
    let jti: String
    if let provided = additionalClaims["jti"] as? String, !provided.isEmpty {
      jti = provided
    } else {
      jti = UUID().uuidString
    }
    claims["iss"] = iss
    claims["sub"] = did
    claims["aud"] = audience
    claims["iat"] = now
    claims["exp"] = exp
    claims["jti"] = jti
    claims["did"] = did
    return claims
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
    let payloadJSON = ok ? jwtJSONDictionary(from: payload) : nil
    return JWTVerificationResult(
      valid: ok,
      payload: payloadJSON,
      error: ok ? nil : "Invalid JWT signature"
    )
  }

  private static func validateJwtWireShape(
    header: [String: Any],
    payload: [String: Any]
  ) -> JWTVerificationResult? {
    guard let alg = header["alg"] as? String, alg == "ES256K" else {
      return JWTVerificationResult(valid: false, error: "Unsupported algorithm. Only ES256K is supported")
    }
    if let typ = header["typ"] as? String, typ != "JWT" {
      return JWTVerificationResult(valid: false, error: "Unsupported JWT typ. Expected JWT or omit typ")
    }
    guard let sub = payload["sub"] as? String, !sub.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string sub")
    }
    guard let aud = payload["aud"] as? String, !aud.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string aud")
    }
    guard let exp = payload["exp"] as? Int, exp > 0 else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a numeric exp (Unix seconds)")
    }
    guard let iss = payload["iss"] as? String, !iss.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string iss")
    }
    if iss != sub {
      return JWTVerificationResult(valid: false, error: "JWT iss must equal sub")
    }
    guard let jti = payload["jti"] as? String, !jti.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string jti")
    }
    if iss.count < 3 || iss.count > 500 {
      return JWTVerificationResult(valid: false, error: "Invalid issuer length. Expected between 3-500 characters")
    }
    if let kid = header["kid"] as? String {
      if kid.isEmpty {
        return JWTVerificationResult(valid: false, error: "JWT header kid must be non-empty when present")
      }
      let expectedKid = "\(iss)\(didJwtKeyFragment)"
      if kid != expectedKid {
        return JWTVerificationResult(valid: false, error: "JWT header kid does not reference issuer DID")
      }
    }
    let now = Int(Date().timeIntervalSince1970)
    if exp < now {
      return JWTVerificationResult(valid: false, error: "Token expired")
    }
    guard let iat = payload["iat"] as? Int else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a numeric iat (Unix seconds)")
    }
    if iat > now + 60 {
      return JWTVerificationResult(valid: false, error: "JWT issued in the future")
    }
    let maxLifetimeSec = 60 * 60 * 24 * 30
    if exp - iat > maxLifetimeSec {
      return JWTVerificationResult(valid: false, error: "JWT lifetime (exp - iat) exceeds maximum")
    }
    return nil
  }
}

public enum JWTError: Error {
  case subjectIssuerMismatch
  case encodeFailed
  case signFailed
  case challengeFieldUnsafe(String)
}