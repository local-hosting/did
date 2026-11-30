import Foundation

/// Verification / parse outcome (parity with JS `JWTVerificationResult`).
public struct JWTVerificationResult: Sendable {
  public var valid: Bool
  public var payload: [String: JwtJSONValue]?
  public var error: String?
  public var issuer: String?
  public var header: [String: JwtJSONValue]?
  public var signature: String?

  public init(
    valid: Bool,
    payload: [String: JwtJSONValue]? = nil,
    error: String? = nil,
    issuer: String? = nil,
    header: [String: JwtJSONValue]? = nil,
    signature: String? = nil
  ) {
    self.valid = valid
    self.payload = payload
    self.error = error
    self.issuer = issuer
    self.header = header
    self.signature = signature
  }

  /// Entity-signing DID from claims (`did` claim, else `sub`, else `issuer`).
  public var did: String? {
    if let did = payload?.jwtString("did") { return did }
    if let sub = payload?.jwtString("sub") { return sub }
    return issuer
  }
}