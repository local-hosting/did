import type { DidMethod, DidResolutionResult } from '../../types/method.js'
import { DID_JWT_KEY_FRAGMENT } from '../../jwt/constants.js'
import { addMulticodecPrefix } from '../../crypto/multicodec.js'
import {
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey,
  parseEntitySigningDid
} from './entity-signing-did.js'
import { publicKeyFromMultibaseBody, entityDidToDidKey } from '../key/key-extract.js'
import {
  createEntitySigningRegistry,
  getEntitySigningRegistry,
  type EntitySigningRegistry,
  DEFAULT_ENTITY_SIGNING_REGISTRY
} from './registry.js'

const VM_TYPE = 'EcdsaSecp256k1VerificationKey2019'

/** Method names + alias keys that should route to this driver in {@link createResolver}. */
export function entitySigningResolverMethodNames(registry: EntitySigningRegistry): string[] {
  const names = new Set<string>(registry.methods)
  for (const [alias, canonical] of Object.entries(registry.methodAliases)) {
    if (registry.methods.has(canonical)) {
      names.add(alias)
    }
  }
  return [...names]
}

function resolveEntityDid(did: string, registry: EntitySigningRegistry): DidResolutionResult {
  const parsed = parseEntitySigningDid(did, registry)
  if (!parsed) {
    return {
      didDocument: null,
      didResolutionMetadata: { error: 'notFound' },
      didDocumentMetadata: {}
    }
  }
  try {
    publicKeyFromMultibaseBody(parsed.multibaseKey)
    const vmId = `${did}${DID_JWT_KEY_FRAGMENT}`
    return {
      didDocument: {
        '@context': 'https://www.w3.org/ns/did/v1',
        id: did,
        controller: did,
        verificationMethod: [
          {
            id: vmId,
            type: VM_TYPE,
            controller: did,
            publicKeyMultibase: parsed.multibaseKey
          }
        ],
        authentication: [vmId],
        assertionMethod: [vmId]
      },
      didResolutionMetadata: { contentType: 'application/did+json' },
      didDocumentMetadata: {}
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return {
      didDocument: null,
      didResolutionMetadata: { error: 'invalidDid', errorMessage: message },
      didDocumentMetadata: {}
    }
  }
}

/**
 * Entity-signing DID method driver.
 *
 * - Pass an explicit `registry` to freeze methods for that driver (recommended for app resolvers).
 * - Omit `registry` to follow {@link getEntitySigningRegistry} / {@link configureEntitySigningRegistry}
 *   at resolve time (used by the default {@link entitySigningMethod} singleton).
 */
export function createEntitySigningMethod(registry?: EntitySigningRegistry): DidMethod {
  if (registry) {
    return {
      methodName: entitySigningResolverMethodNames(registry),
      resolve(did: string): DidResolutionResult {
        return resolveEntityDid(did, registry)
      }
    }
  }

  return {
    get methodName(): string[] {
      return entitySigningResolverMethodNames(getEntitySigningRegistry())
    },
    resolve(did: string): DidResolutionResult {
      return resolveEntityDid(did, getEntitySigningRegistry())
    }
  }
}

/**
 * Default resolver driver — tracks the active entity-signing registry
 * ({@link configureEntitySigningRegistry}), not a snapshot of {@link DEFAULT_ENTITY_SIGNING_REGISTRY}.
 */
export const entitySigningMethod = createEntitySigningMethod()

export function toDidKey(entityDid: string): string | null {
  return entityDidToDidKey(entityDid)
}

export function formatEntityDidFromPublicKey(
  kind: string,
  publicKey: import('../../crypto/keys.js').PublicKey
): string {
  const multibase = multibaseKeyIdFromPublicKey(publicKey, addMulticodecPrefix)
  return formatEntityDidUri(kind, multibase)
}

export { createEntitySigningRegistry, DEFAULT_ENTITY_SIGNING_REGISTRY }