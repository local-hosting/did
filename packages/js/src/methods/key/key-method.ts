import type { DidMethod, DidResolutionResult, VerificationMethod } from '../../types/method.js'
import { DID_JWT_KEY_FRAGMENT } from '../../jwt/constants.js'
import { extractPublicKeyFromDidKeySync, publicKeyFromMultibaseBody } from './key-extract.js'

const VM_TYPE = 'EcdsaSecp256k1VerificationKey2019'

export const keyMethod: DidMethod = {
  methodName: 'key',
  resolve(did: string): DidResolutionResult {
    if (!did.startsWith('did:key:')) {
      return {
        didDocument: null,
        didResolutionMetadata: { error: 'notFound', errorMessage: 'Not a did:key' },
        didDocumentMetadata: {}
      }
    }
    try {
      const multibase = did.slice('did:key:'.length)
      publicKeyFromMultibaseBody(multibase)
      const vmId = `${did}${DID_JWT_KEY_FRAGMENT}`
      const vm: VerificationMethod = {
        id: vmId,
        type: VM_TYPE,
        controller: did,
        publicKeyMultibase: multibase.startsWith('z') ? multibase : `z${multibase}`
      }
      return {
        didDocument: {
          '@context': 'https://www.w3.org/ns/did/v1',
          id: did,
          controller: did,
          verificationMethod: [vm],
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

export { extractPublicKeyFromDidKeySync, publicKeyFromMultibaseBody, entityDidToDidKey } from './key-extract.js'