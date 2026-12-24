#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum Pbkdf2Error: Error, LocalizedError {
  case invalidIterations(Int)
  case invalidLength(Int)

  public var errorDescription: String? {
    switch self {
    case .invalidIterations(let iterations):
      return "PBKDF2 iterations must be an integer from 1 to 10000000 (got \(iterations))"
    case .invalidLength(let length):
      return "PBKDF2 output length must be an integer from 1 to 1024 (got \(length))"
    }
  }
}

/// PBKDF2-HMAC-SHA256. Callers supply password, salt, iterations, and output length.
public func pbkdf2Sha256(password: Data, salt: Data, iterations: Int, length: Int) throws -> Data {
  guard iterations >= 1 && iterations <= 10_000_000 else {
    throw Pbkdf2Error.invalidIterations(iterations)
  }
  guard length >= 1 && length <= 1024 else {
    throw Pbkdf2Error.invalidLength(length)
  }

  let hashLen = SHA256.byteCount
  let blockCount = (length + hashLen - 1) / hashLen
  var derived = Data()
  derived.reserveCapacity(blockCount * hashLen)

  for blockIndex in 1...blockCount {
    var block = Data(salt)
    var counter = UInt32(blockIndex).bigEndian
    withUnsafeBytes(of: &counter) { block.append(contentsOf: $0) }

    var u = Data(HMAC<SHA256>.authenticationCode(for: block, using: SymmetricKey(data: password)))
    var t = u
    if iterations > 1 {
      for _ in 2...iterations {
        u = Data(HMAC<SHA256>.authenticationCode(for: u, using: SymmetricKey(data: password)))
        for i in 0..<hashLen {
          t[i] ^= u[i]
        }
      }
    }
    derived.append(t)
  }

  return derived.prefix(length)
}
