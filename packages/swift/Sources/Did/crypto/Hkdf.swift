#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum HkdfError: Error, LocalizedError {
  case invalidLength(Int)

  public var errorDescription: String? {
    switch self {
    case .invalidLength(let length):
      return "HKDF output length must be an integer from 1 to \(255 * 32) (got \(length))"
    }
  }
}

/// HKDF-SHA256. Callers supply salt and info; this module does not pick app domain strings.
public func hkdfSha256(ikm: Data, salt: Data, info: Data, length: Int) throws -> Data {
  guard length >= 1 && length <= 255 * 32 else {
    throw HkdfError.invalidLength(length)
  }
  let derived = HKDF<SHA256>.deriveKey(
    inputKeyMaterial: SymmetricKey(data: ikm),
    salt: salt,
    info: info,
    outputByteCount: length
  )
  return derived.withUnsafeBytes { Data($0) }
}
