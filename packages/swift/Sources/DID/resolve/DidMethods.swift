import Foundation

private let secp256k1VerificationKeyType = "EcdsaSecp256k1VerificationKey2019"
private let jsonWebKeyType = "JsonWebKey2020"

private func errorMessage(_ error: Error) -> String {
  (error as? LocalizedError)?.errorDescription ?? String(describing: error)
}

public struct KeyMethod: DidMethod {
  public var methodNames: [String] { ["key"] }

  public init() {}

  public func resolve(_ did: String) async -> DidResolutionResult {
    guard did.hasPrefix("did:key:") else {
      return .failure("notFound", "Not a did:key")
    }
    let multibase = String(did.dropFirst("did:key:".count))
    do {
      _ = try publicKeyFromMultibaseBody(multibase)
    } catch {
      return .failure("invalidDid", errorMessage(error))
    }
    return .singleKey(
      did: did,
      method: VerificationMethod(
        id: "\(did)\(didJwtKeyFragment)",
        type: secp256k1VerificationKeyType,
        controller: did,
        publicKeyMultibase: multibase.hasPrefix("z") ? multibase : "z\(multibase)"
      )
    )
  }
}

public struct JwkMethod: DidMethod {
  public var methodNames: [String] { ["jwk"] }

  public init() {}

  public func resolve(_ did: String) async -> DidResolutionResult {
    let jwk: JWK
    do {
      jwk = try parseDidJwk(did)
      _ = try compressedPublicKeyFromJwk(jwk)
    } catch {
      return .failure("invalidDid", errorMessage(error))
    }
    return .singleKey(
      did: did,
      method: VerificationMethod(
        id: "\(did)\(didJwtKeyFragment)",
        type: jsonWebKeyType,
        controller: did,
        publicKeyJwk: jwk
      )
    )
  }
}

/// Entity-signing methods (`did:user:`, `did:host:`, …). Without a pinned registry it follows
/// `configureEntitySigningRegistry` at resolve time.
public struct EntitySigningMethod: DidMethod {
  public let registry: EntitySigningRegistry?

  public init(registry: EntitySigningRegistry? = nil) {
    self.registry = registry
  }

  public var methodNames: [String] {
    entitySigningResolverMethodNames(registry ?? getEntitySigningRegistry())
  }

  public func resolve(_ did: String) async -> DidResolutionResult {
    guard let parsed = parseEntitySigningDid(did, registry: registry ?? getEntitySigningRegistry()) else {
      return .failure("notFound")
    }
    do {
      _ = try publicKeyFromMultibaseBody(parsed.multibaseKey)
    } catch {
      return .failure("invalidDid", errorMessage(error))
    }
    return .singleKey(
      did: did,
      method: VerificationMethod(
        id: "\(did)\(didJwtKeyFragment)",
        type: secp256k1VerificationKeyType,
        controller: did,
        publicKeyMultibase: parsed.multibaseKey
      )
    )
  }
}

public let keyMethod = KeyMethod()
public let jwkMethod = JwkMethod()
public let entitySigningMethod = EntitySigningMethod()

public func createEntitySigningMethod(registry: EntitySigningRegistry? = nil) -> EntitySigningMethod {
  EntitySigningMethod(registry: registry)
}
