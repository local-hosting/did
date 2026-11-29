import Foundation

/// Wire profile from `identity-crypto-parity-v1` fixture `wireDomains`.
public struct CryptoParityWireDomains: Sendable, Decodable {
  public let signingKeyHkdfSalt: String
  public let ecdhAesGcmHkdfSalt: String
  public let entityMethods: [String]
  public let methodAliases: [String: String]
  public let bareBase58StorageMethods: [String]
  public let entitySigningHkdfInfoV1: [String: String]
}

public func signingKeyHkdfSaltFromParityVectors(_ wire: CryptoParityWireDomains) -> String {
  wire.signingKeyHkdfSalt
}

public func configureCryptoParityWireProfile(_ wire: CryptoParityWireDomains) {
  configureEntitySigningRegistry(
    createEntitySigningRegistry(
      CreateEntitySigningRegistryOptions(
        methods: wire.entityMethods,
        methodAliases: wire.methodAliases,
        bareBase58StorageMethods: wire.bareBase58StorageMethods,
        hkdfInfoV1: wire.entitySigningHkdfInfoV1
      )
    )
  )
  configureEcdhWireDomains(saltUtf8: wire.ecdhAesGcmHkdfSalt)
}