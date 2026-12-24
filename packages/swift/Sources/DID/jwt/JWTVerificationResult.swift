import Foundation

/// Verification / parse outcome (parity with JS `JWTVerificationResult`).
public struct JWTVerificationResult: Sendable {
  public var valid: Bool
  public var payload: [String: JSONValue]?
  public var error: String?
  public var issuer: String?
  public var header: [String: JSONValue]?
  public var signature: String?

  public init(
    valid: Bool,
    payload: [String: JSONValue]? = nil,
    error: String? = nil,
    issuer: String? = nil,
    header: [String: JSONValue]? = nil,
    signature: String? = nil
  ) {
    self.valid = valid
    self.payload = payload
    self.error = error
    self.issuer = issuer
    self.header = header
    self.signature = signature
  }

  /// Entity-signing DID from claims — prefer `sub` (authenticated subject), then `issuer`.
  /// The optional `did` claim is ignored when it disagrees with `sub` (rejected at parse/verify).
  public var did: String? {
    if let sub = payload?.jwtString("sub"), !sub.isEmpty { return sub }
    return issuer
  }
}