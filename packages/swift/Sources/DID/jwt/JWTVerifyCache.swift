import Foundation

private let maxVerifyCacheSize = 64

/// Successful verifications keyed by verifier key + JWT + bindings, evicted at `exp`
/// (parity with JS `jwt-verify-cache`).
final class JWTVerifyCache: @unchecked Sendable {
  static let shared = JWTVerifyCache()

  private struct Entry {
    let result: JWTVerificationResult
    let expiresAt: TimeInterval
  }

  private let lock = NSLock()
  private var entries: [String: Entry] = [:]
  private var order: [String] = []

  func get(_ key: String, now: TimeInterval = Date().timeIntervalSince1970) -> JWTVerificationResult? {
    lock.lock()
    defer { lock.unlock() }
    guard let entry = entries[key] else { return nil }
    guard now < entry.expiresAt else {
      removeLocked(key)
      return nil
    }
    return entry.result
  }

  func set(_ key: String, result: JWTVerificationResult) {
    guard let exp = result.payload?["exp"]?.asUnixSeconds, exp > 0 else { return }
    lock.lock()
    defer { lock.unlock() }
    if entries[key] == nil, entries.count >= maxVerifyCacheSize, let oldest = order.first {
      removeLocked(oldest)
    }
    if entries[key] == nil { order.append(key) }
    entries[key] = Entry(result: result, expiresAt: TimeInterval(exp))
  }

  func clear(jwt: String? = nil) {
    lock.lock()
    defer { lock.unlock() }
    guard let jwt else {
      entries.removeAll()
      order.removeAll()
      return
    }
    for key in order where Self.key(key, matchesJwt: jwt) {
      removeLocked(key)
    }
  }

  private func removeLocked(_ key: String) {
    entries[key] = nil
    order.removeAll { $0 == key }
  }

  private static func key(_ key: String, matchesJwt jwt: String) -> Bool {
    let parts = key.split(separator: "\0", maxSplits: 1, omittingEmptySubsequences: false)
    let rest = parts.count == 2 ? String(parts[1]) : key
    return rest == jwt || rest.hasPrefix("\(jwt)\0")
  }
}

/// Cache key: verifier public key, JWT, and audience/subject bindings (absent ≠ empty string).
public func jwtVerifyCacheKey(_ jwt: String, publicKey: PublicKey, audience: String? = nil, subject: String? = nil) -> String {
  let verifierId = publicKey.toHex()
  guard audience != nil || subject != nil else {
    return "\(verifierId)\0\(jwt)"
  }
  let bindings = (try? JSONEncoder().encode([audience, subject])).map { String(decoding: $0, as: UTF8.self) } ?? ""
  return "\(verifierId)\0\(jwt)\0\(bindings)"
}

/// Read a cached verification without verifying.
public func peekJwtVerificationCache(
  _ jwt: String,
  publicKey: PublicKey,
  audience: String? = nil,
  subject: String? = nil
) -> JWTVerificationResult? {
  JWTVerifyCache.shared.get(jwtVerifyCacheKey(jwt, publicKey: publicKey, audience: audience, subject: subject))
}

/// Clear the verification cache, or only entries for one JWT.
public func clearVerifyCache(_ jwt: String? = nil) {
  JWTVerifyCache.shared.clear(jwt: jwt)
}
