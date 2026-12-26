import Foundation

public enum JWTUtils {
  public static let defaultJWTRefreshLeadSeconds: TimeInterval = 1800

  public static func jwtExpirationDate(_ jwt: String) -> Date? {
    guard let exp = jwtExpirationUnix(jwt) else { return nil }
    return Date(timeIntervalSince1970: TimeInterval(exp))
  }

  public static func jwtExpirationUnix(_ jwt: String) -> Int? {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3,
          let payloadData = base64UrlDecode(String(parts[1])),
          let raw = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
          let payload = jwtJSONDictionary(from: raw),
          let exp = payload.jwtUnixSeconds("exp"),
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
    let reservedKeys: Set<String> = ["nonce", "host", "user", "hosturl", "userdid"]
    if let additional = context.additionalFields {
      for (key, value) in additional.sorted(by: { $0.key < $1.key }) {
        try assertChallengeFieldSafe(label: "additionalFields key (\(key))", value: key)
        try assertChallengeFieldSafe(label: "additionalFields[\(key)]", value: value)
        let label = key.split(separator: ":", maxSplits: 1).first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? key
        if reservedKeys.contains(label.lowercased()) {
          throw JWTError.challengeFieldUnsafe("additionalFields must not shadow reserved challenge key: \(key)")
        }
        parts.append("\(key): \(value)")
      }
    }
    parts.append("Nonce: \(context.nonce)")
    return parts.joined(separator: "\n")
  }

  public static func generateChallengeNonce() -> String {
    let bytes = didSecureRandomBytes(10)
    let ms = Int64(Date().timeIntervalSince1970 * 1000)
    return "\(ms)-\(bytes.hexString)"
  }

  private static func assertChallengeFieldSafe(label: String, value: String) throws {
    // Compare scalars: "\r\n" is a single Character, so a Character search misses it.
    if value.unicodeScalars.contains(where: { $0 == "\r" || $0 == "\n" }) {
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
    guard expiresIn.isFinite, expiresIn > 0 else {
      throw JWTError.invalidExpiresIn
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
          let payloadData = try? JSONSerialization.data(withJSONObject: payload.toJSONObject())
    else { throw JWTError.encodeFailed }

    let headerB64 = base64UrlEncode(headerData)
    let payloadB64 = base64UrlEncode(payloadData)
    let unsigned = "\(headerB64).\(payloadB64)"
    guard let unsignedData = unsigned.data(using: .utf8) else { throw JWTError.encodeFailed }
    let sigHex = try await privateKey.signMessage(unsignedData)
    guard let sig = Data(hexString: sigHex) else { throw JWTError.signFailed }
    return "\(unsigned).\(base64UrlEncode(sig))"
  }

  /// Typed extra claims (`JSONValue`); merged like `createJWT` `additionalClaims`.
  public static func createJWT(
    did: String,
    privateKey: PrivateKey,
    audience: String,
    issuer: String? = nil,
    expiresIn: TimeInterval = 3600,
    additionalClaimsJson claims: [String: JSONValue],
    includeKidInHeader: Bool = true
  ) async throws -> String {
    try await createJWT(
      did: did,
      privateKey: privateKey,
      audience: audience,
      issuer: issuer,
      expiresIn: expiresIn,
      additionalClaims: claims.mapValues { $0.toJSONObject() },
      includeKidInHeader: includeKidInHeader
    )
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
          let headerRaw = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
          let header = jwtJSONDictionary(from: headerRaw),
          let payloadData = base64UrlDecode(payloadB64),
          let payloadRaw = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
          let payload = jwtJSONDictionary(from: payloadRaw)
    else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT header or payload")
    }
    if let shape = validateJwtWireShape(header: header, payload: payload) {
      return shape
    }
    let signatureB64 = String(parts[2])
    return JWTVerificationResult(
      valid: true,
      payload: payload,
      issuer: payload.jwtString("iss"),
      header: header,
      signature: signatureB64
    )
  }

  private static func buildJwtPayload(
    did: String,
    iss: String,
    audience: String,
    expiresIn: TimeInterval,
    additionalClaims: [String: Any]
  ) -> [String: JSONValue] {
    let now = Int(Date().timeIntervalSince1970)
    let lifetime = Int(expiresIn)
    let exp = now + lifetime
    var claims: [String: JSONValue] = [:]
    for (key, value) in additionalClaims {
      guard !["iss", "sub", "aud", "iat", "exp", "jti", "did"].contains(key),
            let json = JSONValue(jsonObject: value)
      else { continue }
      claims[key] = json
    }
    let jti: String
    if let provided = additionalClaims["jti"] as? String, !provided.isEmpty {
      jti = provided
    } else {
      jti = UUID().uuidString
    }
    claims["iss"] = .string(iss)
    claims["sub"] = .string(did)
    claims["aud"] = .string(audience)
    claims["iat"] = .int(now)
    claims["exp"] = .int(exp)
    claims["jti"] = .string(jti)
    claims["did"] = .string(did)
    return claims
  }

  /// Verify a JWT with the key embedded in its own `iss` DID (parity with JS `verifyDidJWT`).
  /// Prefer this over `verifyJWT(_:publicKey:)` for auth: it proves the issuer signed the token.
  /// Supports `did:key`, `did:jwk`, and registered entity-signing methods.
  public static func verifyDidJWT(
    _ jwt: String,
    audience: String,
    subject: String? = nil
  ) async -> JWTVerificationResult {
    guard !audience.isEmpty else {
      return JWTVerificationResult(valid: false, error: "verifyDidJWT requires a non-empty audience")
    }
    let parsed = parseJWT(jwt)
    guard parsed.valid, let issuer = parsed.issuer else { return parsed }
    guard let publicKey = try? extractPublicKeyForAuth(issuer) else {
      return JWTVerificationResult(valid: false, error: "DID resolution failed: no key for issuer \(issuer)")
    }
    return await verifyJWT(jwt, publicKey: publicKey, audience: audience, subject: subject)
  }

  /// Verify a JWT against a caller-supplied key. `publicKey` must be the key of the token's `iss`
  /// DID — this method does not check that link. Prefer `verifyDidJWT(_:audience:subject:)`.
  public static func verifyJWT(
    _ jwt: String,
    publicKey: PublicKey,
    audience: String? = nil,
    subject: String? = nil
  ) async -> JWTVerificationResult {
    let cacheKey = jwtVerifyCacheKey(jwt, publicKey: publicKey, audience: audience, subject: subject)
    if let cached = JWTVerifyCache.shared.get(cacheKey) {
      return cached
    }
    let result = await runVerifyJWT(jwt, publicKey: publicKey, audience: audience, subject: subject)
    if result.valid {
      JWTVerifyCache.shared.set(cacheKey, result: result)
    }
    return result
  }

  private static func runVerifyJWT(
    _ jwt: String,
    publicKey: PublicKey,
    audience: String?,
    subject: String?
  ) async -> JWTVerificationResult {
    let parts = jwt.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3 else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT format")
    }
    let headerB64 = String(parts[0])
    let payloadB64 = String(parts[1])
    let signatureB64 = String(parts[2])
    guard let headerData = base64UrlDecode(headerB64),
          let headerRaw = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
          let header = jwtJSONDictionary(from: headerRaw),
          let payloadData = base64UrlDecode(payloadB64),
          let payloadRaw = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
          let payload = jwtJSONDictionary(from: payloadRaw)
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
    guard ok else {
      return JWTVerificationResult(valid: false, error: "Invalid JWT signature")
    }
    if let audience {
      guard let aud = payload.jwtString("aud"), aud == audience else {
        return JWTVerificationResult(
          valid: false,
          error: "JWT audience mismatch: expected \(audience), got \(payload.jwtString("aud") ?? "nil")"
        )
      }
    }
    if let subject {
      guard let sub = payload.jwtString("sub"), sub == subject else {
        return JWTVerificationResult(
          valid: false,
          error: "JWT subject mismatch: expected \(subject), got \(payload.jwtString("sub") ?? "nil")"
        )
      }
    }
    return JWTVerificationResult(
      valid: true,
      payload: payload,
      issuer: payload.jwtString("iss"),
      header: header,
      signature: signatureB64
    )
  }

  private static func validateJwtWireShape(
    header: [String: JSONValue],
    payload: [String: JSONValue]
  ) -> JWTVerificationResult? {
    let alg = header.jwtString("alg") ?? "undefined"
    guard alg == "ES256K" else {
      return JWTVerificationResult(
        valid: false,
        error: "Unsupported algorithm: \(alg). Only ES256K is supported"
      )
    }
    if let typ = header.jwtString("typ"), typ != "JWT" {
      return JWTVerificationResult(
        valid: false,
        error: "Unsupported JWT typ: \(typ). Expected JWT or omit typ"
      )
    }
    guard let sub = payload.jwtString("sub"), !sub.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string sub")
    }
    guard let aud = payload.jwtString("aud"), !aud.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string aud")
    }
    guard let exp = payload.jwtUnixSeconds("exp"), exp > 0 else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a numeric exp (Unix seconds)")
    }
    guard let iss = payload.jwtString("iss"), !iss.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string iss")
    }
    if iss != sub {
      return JWTVerificationResult(valid: false, error: "JWT iss must equal sub")
    }
    if let didClaim = payload.jwtString("did"), didClaim != sub {
      return JWTVerificationResult(valid: false, error: "JWT did claim must equal sub when present")
    }
    guard let jti = payload.jwtString("jti"), !jti.isEmpty else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a non-empty string jti")
    }
    if iss.count < 3 || iss.count > 500 {
      return JWTVerificationResult(
        valid: false,
        error: "Invalid issuer length: \(iss.count). Expected between 3-500 characters"
      )
    }
    if header["kid"] != nil {
      guard let kid = header.jwtString("kid"), !kid.isEmpty else {
        return JWTVerificationResult(valid: false, error: "Invalid JWT header: kid must be a non-empty string")
      }
      let expectedKid = "\(iss)\(didJwtKeyFragment)"
      if kid != expectedKid {
        return JWTVerificationResult(
          valid: false,
          error:
            "JWT header kid (\(kid)) must equal issuer DID with \(didJwtKeyFragment) (\(expectedKid))"
        )
      }
    }
    return validateJwtExpiryAndIat(payload)
  }

  private static func validateJwtExpiryAndIat(_ payload: [String: JSONValue]) -> JWTVerificationResult? {
    guard let exp = payload.jwtUnixSeconds("exp") else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a numeric exp (Unix seconds)")
    }
    let now = Int(Date().timeIntervalSince1970)
    if exp < now {
      return JWTVerificationResult(valid: false, error: "JWT has expired")
    }
    if payload["iat"] != nil {
      guard let iat = payload.jwtUnixSeconds("iat") else {
        return JWTVerificationResult(valid: false, error: "JWT payload iat must be a finite number when present")
      }
      if iat > now + 60 {
        return JWTVerificationResult(valid: false, error: "JWT issued in the future")
      }
    }
    if payload["nbf"] != nil {
      guard let nbf = payload.jwtUnixSeconds("nbf") else {
        return JWTVerificationResult(valid: false, error: "JWT payload nbf must be a finite number when present")
      }
      if nbf > now + 60 {
        return JWTVerificationResult(valid: false, error: "JWT is not yet valid (nbf is in the future)")
      }
    }
    guard let iat = payload.jwtUnixSeconds("iat") else {
      return JWTVerificationResult(valid: false, error: "JWT payload must include a numeric iat (Unix seconds)")
    }
    if iat < 0 {
      return JWTVerificationResult(
        valid: false,
        error: "JWT payload iat must be a non-negative Unix timestamp"
      )
    }
    let (lifetime, overflow) = exp.subtractingReportingOverflow(iat)
    if overflow || lifetime < 0 {
      return JWTVerificationResult(
        valid: false,
        error: "JWT exp must be greater than or equal to iat"
      )
    }
    let maxLifetimeSec = 60 * 60 * 24 * 30
    if lifetime > maxLifetimeSec {
      return JWTVerificationResult(
        valid: false,
        error: "JWT lifetime (exp - iat) exceeds \(maxLifetimeSec) seconds"
      )
    }
    return nil
  }
}

public enum JWTError: Error {
  case subjectIssuerMismatch
  case encodeFailed
  case signFailed
  case challengeFieldUnsafe(String)
  case invalidExpiresIn
}