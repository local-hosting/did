import Foundation

/// JWT `aud` must be a single string (parity with JS `JWT_AUD_STRING_ONLY`).
public let jwtAudStringOnly = true

/// `expiresIn` as seconds: positive number, or `<n>s|m|h|d`.
public func parseExpiresInStrict(_ expiresIn: String) throws -> Int {
  let trimmed = expiresIn.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  let digits = trimmed.dropLast()
  guard let unit = trimmed.last, !digits.isEmpty,
        digits.allSatisfy({ $0.isASCII && $0.isNumber }),
        let amount = Int(digits)
  else {
    throw DIDError("JWT_NOEXP", "Invalid expiresIn: \(expiresIn)")
  }
  switch unit {
  case "s": return amount
  case "m": return amount * 60
  case "h": return amount * 3600
  case "d": return amount * 86400
  default: throw DIDError("JWT_NOEXP", "Invalid expiresIn: \(expiresIn)")
  }
}

public func parseExpiresInStrict(_ expiresIn: TimeInterval) throws -> Int {
  guard expiresIn.isFinite, expiresIn > 0 else {
    throw DIDError("JWT_NOEXP", "expiresIn must be a positive number of seconds")
  }
  return Int(expiresIn.rounded(.down))
}
