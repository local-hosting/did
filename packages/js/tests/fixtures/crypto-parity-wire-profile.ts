/**
 * Apply HKDF / ECDH / entity-method registry from `vectors/crypto-parity.vectors.json`.
 * Legacy wire literals stay in the fixture file only (not in package defaults).
 */
import vectors from '../../../../vectors/crypto-parity.vectors.json' with { type: 'json' }
import { configureEcdhWireDomains } from '../../src/crypto/ecdh-wire-domains.js'
import {
  configureEntitySigningRegistry,
  createEntitySigningRegistry
} from '../../src/methods/entity-signing/registry.js'

const wire = vectors.wireDomains

export function signingKeyHkdfSaltFromParityVectors(): string {
  return wire.signingKeyHkdfSalt
}

export function configureCryptoParityWireProfile(): void {
  configureEntitySigningRegistry(
    createEntitySigningRegistry({
      methods: wire.entityMethods,
      methodAliases: wire.methodAliases,
      bareBase58StorageMethods: wire.bareBase58StorageMethods,
      hkdfInfoV1: wire.entitySigningHkdfInfoV1
    })
  )
  configureEcdhWireDomains(wire.ecdhAesGcmHkdfSalt)
}