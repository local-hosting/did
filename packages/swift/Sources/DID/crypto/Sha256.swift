#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

/// SHA-256 digest of `data`.
public func sha256Bytes(_ data: Data) -> Data {
  Data(SHA256.hash(data: data))
}

/// Lowercase hex SHA-256 digest of `data`.
public func sha256Hex(_ data: Data) -> String {
  sha256Bytes(data).map { String(format: "%02x", $0) }.joined()
}
