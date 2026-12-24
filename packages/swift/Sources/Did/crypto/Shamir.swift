import Foundation
import Security

/// One Shamir share of a secret byte string. Index is 1–255.
public struct ShamirShare: Sendable, Equatable {
  public let index: Int
  public let threshold: Int
  public let value: Data

  public init(index: Int, threshold: Int, value: Data) {
    self.index = index
    self.threshold = threshold
    // Copy so slices (non-zero startIndex) are safe to index from 0 in combineShares.
    self.value = Data(value)
  }
}

public enum ShamirError: Error, LocalizedError {
  case secret
  case threshold
  case shareCount
  case shareIndex
  case length
  case duplicate(Int)
  case divZero

  public var errorDescription: String? {
    switch self {
    case .secret:
      return "Secret length must be 1–1024 bytes"
    case .threshold:
      return "Threshold must be an integer 2–255 and combine requires at least that many shares"
    case .shareCount:
      return "Share count must be an integer from threshold to 255"
    case .shareIndex:
      return "Share index must be an integer 1–255"
    case .length:
      return "All shares must have the same value length"
    case .duplicate(let index):
      return "Duplicate share index \(index)"
    case .divZero:
      return "Cannot invert zero in GF(256)"
    }
  }
}

private let shamirMinThreshold = 2
private let shamirMaxShares = 255
private let shamirMaxSecretLength = 1024
private let shamirGfPoly: UInt8 = 0x1b

private func gfMul(_ left: UInt8, _ right: UInt8) -> UInt8 {
  var product: UInt8 = 0
  var a = left
  var b = right
  for _ in 0..<8 {
    if b & 1 != 0 { product ^= a }
    let high = a & 0x80
    a = (a << 1)
    if high != 0 { a ^= shamirGfPoly }
    b >>= 1
  }
  return product
}

private func gfInv(_ value: UInt8) throws -> UInt8 {
  if value == 0 { throw ShamirError.divZero }
  var result: UInt8 = 1
  var base = value
  var exp = 254
  while exp > 0 {
    if exp & 1 != 0 { result = gfMul(result, base) }
    base = gfMul(base, base)
    exp >>= 1
  }
  return result
}

private func evalPolynomial(_ coefficients: [UInt8], x: UInt8) -> UInt8 {
  var y: UInt8 = 0
  for coefficient in coefficients.reversed() {
    y = gfMul(y, x) ^ coefficient
  }
  return y
}

private func secureRandomBytes(_ count: Int) throws -> [UInt8] {
  var bytes = [UInt8](repeating: 0, count: count)
  let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
  if status != errSecSuccess {
    throw ShamirError.secret
  }
  return bytes
}

private func assertShare(_ share: ShamirShare) throws {
  if share.index < 1 || share.index > shamirMaxShares { throw ShamirError.shareIndex }
  if share.threshold < shamirMinThreshold || share.threshold > shamirMaxShares {
    throw ShamirError.threshold
  }
  if share.value.isEmpty { throw ShamirError.secret }
}

/// Split `secret` into `shareCount` shares. Any `threshold` shares reconstruct the secret.
public func splitSecret(secret: Data, threshold: Int, shareCount: Int) throws -> [ShamirShare] {
  if secret.isEmpty || secret.count > shamirMaxSecretLength { throw ShamirError.secret }
  if threshold < shamirMinThreshold || threshold > shamirMaxShares { throw ShamirError.threshold }
  if shareCount < threshold || shareCount > shamirMaxShares { throw ShamirError.shareCount }

  var values = Array(repeating: Data(count: secret.count), count: shareCount)
  let secretBytes = [UInt8](secret)
  for byteIndex in 0..<secretBytes.count {
    var coefficients = [UInt8](repeating: 0, count: threshold)
    coefficients[0] = secretBytes[byteIndex]
    let random = try secureRandomBytes(threshold - 1)
    for offset in 0..<random.count {
      coefficients[offset + 1] = random[offset]
    }
    for shareOffset in 0..<shareCount {
      let x = UInt8(shareOffset + 1)
      values[shareOffset][byteIndex] = evalPolynomial(coefficients, x: x)
    }
  }

  return values.enumerated().map { offset, value in
    ShamirShare(index: offset + 1, threshold: threshold, value: value)
  }
}

/// Reconstruct the secret from at least `threshold` unique shares.
public func combineShares(_ shares: [ShamirShare]) throws -> Data {
  guard let first = shares.first else { throw ShamirError.threshold }
  try assertShare(first)
  if shares.count < first.threshold { throw ShamirError.threshold }

  var seen = Set<Int>()
  for share in shares {
    try assertShare(share)
    if share.threshold != first.threshold { throw ShamirError.threshold }
    if share.value.count != first.value.count { throw ShamirError.length }
    if seen.contains(share.index) { throw ShamirError.duplicate(share.index) }
    seen.insert(share.index)
  }

  let used = Array(shares.prefix(first.threshold))
  var secret = Data(count: first.value.count)
  for byteIndex in 0..<secret.count {
    var recovered: UInt8 = 0
    for i in 0..<used.count {
      let xi = UInt8(used[i].index)
      let yi = used[i].value[byteIndex]
      var lagrange: UInt8 = 1
      for j in 0..<used.count {
        if i == j { continue }
        let xj = UInt8(used[j].index)
        lagrange = gfMul(lagrange, gfMul(xj, try gfInv(xi ^ xj)))
      }
      recovered ^= gfMul(yi, lagrange)
    }
    secret[byteIndex] = recovered
  }
  return secret
}
