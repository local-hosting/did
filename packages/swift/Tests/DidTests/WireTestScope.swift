import DID
import Foundation

/// Saves and restores process-wide wire registries (Swift Testing runs suites in parallel).
enum WireTestScope {
  private static let lock = NSLock()

  static func restoreDefaultEntitySigningRegistry() {
    configureEntitySigningRegistry(defaultEntitySigningRegistry)
  }

  static func restoreDefaultDisplayRegistry() {
    configureDisplayRegistry(defaultDisplayRegistry)
  }

  @discardableResult
  static func withDefaultWireProfile<R>(_ body: () throws -> R) rethrows -> R {
    lock.lock()
    defer { lock.unlock() }
    return try body()
  }

  @discardableResult
  static func withEntitySigningRegistry<R>(
    _ options: CreateEntitySigningRegistryOptions,
    _ body: () throws -> R
  ) rethrows -> R {
    lock.lock()
    defer { lock.unlock() }
    let previous = getEntitySigningRegistry()
    configureEntitySigningRegistry(createEntitySigningRegistry(options))
    defer { configureEntitySigningRegistry(previous) }
    return try body()
  }

  @discardableResult
  static func withCryptoParityWireProfile<R>(
    _ wire: CryptoParityWireDomains,
    _ body: () throws -> R
  ) rethrows -> R {
    lock.lock()
    defer { lock.unlock() }
    let previousEntity = getEntitySigningRegistry()
    configureCryptoParityWireProfile(wire)
    defer { configureEntitySigningRegistry(previousEntity) }
    return try body()
  }

  @discardableResult
  static func withCryptoParityWireProfile<R>(
    _ wire: CryptoParityWireDomains,
    _ body: () async throws -> R
  ) async rethrows -> R {
    lock.lock()
    defer { lock.unlock() }
    let previousEntity = getEntitySigningRegistry()
    configureCryptoParityWireProfile(wire)
    defer { configureEntitySigningRegistry(previousEntity) }
    return try await body()
  }

  @discardableResult
  static func withDisplayRegistry<R>(
    _ registry: DisplayRegistry,
    entitySigning: CreateEntitySigningRegistryOptions? = nil,
    _ body: () throws -> R
  ) rethrows -> R {
    lock.lock()
    defer { lock.unlock() }
    let previousDisplay = getDisplayRegistry()
    let previousEntity = getEntitySigningRegistry()
    configureDisplayRegistry(registry)
    if let entitySigning {
      configureEntitySigningRegistry(createEntitySigningRegistry(entitySigning))
    }
    defer {
      configureDisplayRegistry(previousDisplay)
      configureEntitySigningRegistry(previousEntity)
    }
    return try body()
  }
}