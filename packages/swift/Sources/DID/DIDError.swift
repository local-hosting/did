import Foundation

/// Coded error (parity with JS `createError(code, message)`).
public struct DIDError: Error, LocalizedError, Equatable, Sendable {
  public let code: String
  public let message: String

  public init(_ code: String, _ message: String) {
    self.code = code
    self.message = message
  }

  public var errorDescription: String? { message }
}
