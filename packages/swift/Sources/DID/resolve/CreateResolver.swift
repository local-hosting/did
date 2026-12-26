import Foundation

/// Routes `did:<method>:` to a method driver (parity with JS `createResolver`).
public struct Resolver: Sendable {
  private let byName: [String: any DidMethod]
  private let liveEntity: EntitySigningMethod?

  init(methods: [any DidMethod]) {
    var byName: [String: any DidMethod] = [:]
    var liveEntity: EntitySigningMethod?
    for method in methods {
      if let entity = method as? EntitySigningMethod, entity.registry == nil {
        liveEntity = entity
        continue
      }
      for name in method.methodNames {
        byName[name.lowercased()] = method
      }
    }
    self.byName = byName
    self.liveEntity = liveEntity
  }

  public func resolve(_ did: String) async -> DidResolutionResult {
    guard did.lowercased().hasPrefix("did:") else {
      return .failure("invalidDid", "Missing did:method:")
    }
    let rest = did.dropFirst("did:".count)
    guard let colon = rest.firstIndex(of: ":"), colon != rest.startIndex else {
      return .failure("invalidDid", "Missing did:method:")
    }
    let methodSegment = rest[..<colon].lowercased()
    if let driver = byName[methodSegment] {
      return await driver.resolve(did)
    }
    if let liveEntity, liveEntity.methodNames.contains(methodSegment) {
      return await liveEntity.resolve(did)
    }
    return .failure("methodNotSupported")
  }
}

public func createResolver(methods: [any DidMethod] = [keyMethod, jwkMethod, entitySigningMethod]) -> Resolver {
  Resolver(methods: methods)
}

/// Public key for a verification method via resolution (`kid` defaults to `<did>#key-1`).
public func publicKeyForVerificationMethod(
  _ did: String,
  kid: String? = nil,
  resolver: Resolver = createResolver()
) async throws -> PublicKey {
  let vmRef = kid ?? "\(did)\(didJwtKeyFragment)"
  let resolved = await resolver.resolve(did)
  guard let methods = resolved.didDocument?.verificationMethod, !methods.isEmpty else {
    throw DIDError("DID_RESOLVE", "No verification methods in DID document")
  }
  guard let method = methods.first(where: { $0.id == vmRef }) else {
    throw DIDError("DID_VM", "Verification method not found: \(vmRef)")
  }
  if let multibase = method.publicKeyMultibase {
    return try publicKeyFromMultibaseBody(multibase)
  }
  if let jwk = method.publicKeyJwk {
    return try jwkToPublicKey(jwk)
  }
  throw DIDError("DID_VM", "Verification method has no key material")
}
