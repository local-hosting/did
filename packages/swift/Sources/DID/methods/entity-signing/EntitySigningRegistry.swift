import Foundation

public struct EntitySigningRegistry: Sendable {
  public let methods: Set<String>
  public let methodAliases: [String: String]
  public let bareBase58StorageMethods: Set<String>
  public let hkdfInfoV1: [String: String]
  public let hkdfSaltV1: String?
}

public struct CreateEntitySigningRegistryOptions: Sendable {
  public var methods: [String]
  public var methodAliases: [String: String] = [:]
  public var bareBase58StorageMethods: [String] = []
  public var hkdfInfoV1: [String: String] = [:]
  public var hkdfSaltV1: String?

  public init(
    methods: [String],
    methodAliases: [String: String] = [:],
    bareBase58StorageMethods: [String] = [],
    hkdfInfoV1: [String: String] = [:],
    hkdfSaltV1: String? = nil
  ) {
    self.methods = methods
    self.methodAliases = methodAliases
    self.bareBase58StorageMethods = bareBase58StorageMethods
    self.hkdfInfoV1 = hkdfInfoV1
    self.hkdfSaltV1 = hkdfSaltV1
  }
}

public func createEntitySigningRegistry(_ options: CreateEntitySigningRegistryOptions) -> EntitySigningRegistry {
  let methods = Set(
    options.methods
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
      .filter { !$0.isEmpty }
  )
  precondition(!methods.isEmpty, "entity signing registry requires at least one method name")
  var aliases: [String: String] = [:]
  for (raw, canonical) in options.methodAliases {
    aliases[raw.lowercased()] = canonical.lowercased()
  }
  let bare = Set(options.bareBase58StorageMethods.map { $0.lowercased() })
  let salt = options.hkdfSaltV1?.trimmingCharacters(in: .whitespacesAndNewlines)
  return EntitySigningRegistry(
    methods: methods,
    methodAliases: aliases,
    bareBase58StorageMethods: bare,
    hkdfInfoV1: options.hkdfInfoV1,
    hkdfSaltV1: (salt?.isEmpty == false) ? salt : nil
  )
}

private let genericMethods = ["user", "agent", "host", "worker", "org"]

public let defaultEntitySigningRegistry = createEntitySigningRegistry(
  CreateEntitySigningRegistryOptions(
    methods: genericMethods,
    methodAliases: ["server": "host", "bot": "agent"]
  )
)

private let registryLock = NSLock()
private var activeRegistry: EntitySigningRegistry = defaultEntitySigningRegistry

private enum ScopedEntitySigningRegistry {
  @TaskLocal static var current: EntitySigningRegistry?
}

/// Run `operation` with `registry` for this task and its child tasks, leaving the
/// process-wide registry from `configureEntitySigningRegistry` untouched.
public func withEntitySigningRegistry<R>(
  _ registry: EntitySigningRegistry,
  operation: () async throws -> R
) async rethrows -> R {
  try await ScopedEntitySigningRegistry.$current.withValue(registry, operation: operation)
}

public func getEntitySigningRegistry() -> EntitySigningRegistry {
  if let scoped = ScopedEntitySigningRegistry.current { return scoped }
  registryLock.lock()
  defer { registryLock.unlock() }
  return activeRegistry
}

public func configureEntitySigningRegistry(_ registry: EntitySigningRegistry) {
  registryLock.lock()
  activeRegistry = registry
  registryLock.unlock()
}

public func parseEntityMethodName(_ raw: String, registry: EntitySigningRegistry = getEntitySigningRegistry()) -> String? {
  let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  guard !lower.isEmpty else { return nil }
  let canonical = registry.methodAliases[lower] ?? lower
  return registry.methods.contains(canonical) ? canonical : nil
}

/// Registered methods only, without requiring valid multibase key material.
public func parseEntityMethodNameLoose(_ raw: String, registry: EntitySigningRegistry = getEntitySigningRegistry()) -> String? {
  parseEntityMethodName(raw, registry: registry)
}