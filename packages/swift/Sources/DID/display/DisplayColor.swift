#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public func colorFromDidSeed(_ base58Seed: String) -> String {
  let digest = SHA256.hash(data: Data(base58Seed.utf8))
  let bytes = Array(digest.prefix(3))
  let colorHex = bytes.map { String(format: "%02x", $0) }.joined()
  return "#\(colorHex)"
}