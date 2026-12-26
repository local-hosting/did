import Foundation

/// 256-bit digest from a stable label — test harnesses only (not production identities).
@_spi(Testing)
public func sha256Entropy(_ label: String) -> Data {
  sha256Bytes(Data(label.utf8))
}

/// Parallel prewarm for test suites; results keep slot order.
@_spi(Testing)
public func pregeneratePool<T: Sendable>(
  _ count: Int,
  factory: @escaping @Sendable (Int) async throws -> T
) async throws -> [T] {
  guard count > 0 else { return [] }
  return try await withThrowingTaskGroup(of: (Int, T).self) { group in
    for index in 0..<count {
      group.addTask { (index, try await factory(index)) }
    }
    var slots = [T?](repeating: nil, count: count)
    for try await (index, value) in group {
      slots[index] = value
    }
    return slots.compactMap { $0 }
  }
}

@_spi(Testing)
public struct SigningPrincipalPoolConfig: Sendable {
  public var size: Int
  public var kind: String
  /// Seed bytes per slot — caller keeps labels deterministic.
  public var seedForSlot: @Sendable (Int) -> Data

  public init(size: Int, kind: String, seedForSlot: @escaping @Sendable (Int) -> Data) {
    self.size = size
    self.kind = kind
    self.seedForSlot = seedForSlot
  }
}

/// Pre-mint signing principals for conformance or perf-sensitive tests.
@_spi(Testing)
public func prewarmSigningPrincipalPool(_ config: SigningPrincipalPoolConfig) async throws -> [SigningPrincipal] {
  try await pregeneratePool(config.size) { index in
    try createSigningPrincipalFromSeed(config.seedForSlot(index), kind: config.kind)
  }
}

/// LIFO stack over prewarmed principals.
@_spi(Testing)
public final class SigningPrincipalPool: @unchecked Sendable {
  private let lock = NSLock()
  private var stack: [SigningPrincipal]

  private init(_ items: [SigningPrincipal]) {
    stack = items
  }

  public static func create(_ config: SigningPrincipalPoolConfig) async throws -> SigningPrincipalPool {
    SigningPrincipalPool(try await prewarmSigningPrincipalPool(config))
  }

  public func acquire() throws -> SigningPrincipal {
    lock.lock()
    defer { lock.unlock() }
    guard let principal = stack.popLast() else {
      throw DIDError("POOL_EXHAUSTED", "SigningPrincipalPool exhausted")
    }
    return principal
  }

  public func release(_ principal: SigningPrincipal) {
    lock.lock()
    stack.append(principal)
    lock.unlock()
  }

  public func remaining() -> Int {
    lock.lock()
    defer { lock.unlock() }
    return stack.count
  }
}
