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
  type EntitySigningRegistry,
  DEFAULT_ENTITY_SIGNING_REGISTRY
} from './registry.js'

const VM_TYPE = 'EcdsaSecp256k1VerificationKey2019'

export function createEntitySigningMethod(
  registry: EntitySigningRegistry = DEFAULT_ENTITY_SIGNING_REGISTRY
): DidMethod {
  return {
    methodName: [...registry.methods],
    resolve(did: string): DidResolutionResult {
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
  }
}

/** Default resolver driver (generic methods only). */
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