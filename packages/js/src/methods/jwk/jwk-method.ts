import { Buffer } from 'buffer'
import { base64url } from '@scure/base'
import type { DidMethod, DidResolutionResult } from '../../types/method.js'
import type { JWK } from '../../types/crypto.js'
import { compressedPublicKeyFromJwk } from '../../crypto/jwk-parity.js'
import { DID_JWT_KEY_FRAGMENT } from '../../jwt/constants.js'
import { createError } from '../../error.js'

const VM_TYPE = 'JsonWebKey2020'

export function parseDidJwk(did: string): JWK {
  if (!did.startsWith('did:jwk:')) {
    throw createError('JWK_DID', 'Expected did:jwk:')
  }
  const payload = did.slice('did:jwk:'.length)
  if (payload.length < 16) {
    throw createError('JWK_DID_SHORT', 'did:jwk method-specific-id too short')
  }
  let jwk: JWK
  try {
    jwk = JSON.parse(new TextDecoder().decode(base64url.decode(payload))) as JWK
  } catch {
    throw createError('JWK_DID_MALFORMED', 'did:jwk payload is not valid base64url JSON')
  }
  if (jwk.kty !== 'EC' || jwk.crv !== 'secp256k1') {
    throw createError('JWK_DID_UNSUPPORTED', 'did:jwk expects EC secp256k1 JWK')
  }
  if (typeof jwk.x !== 'string' || jwk.x.length < 16) {
    throw createError('JWK_DID_INCOMPLETE', 'did:jwk requires non-empty x coordinate')
  }
  return jwk
}

export const jwkMethod: DidMethod = {
  methodName: 'jwk',
  resolve(did: string): DidResolutionResult {
    try {
      const jwk = parseDidJwk(did)
      compressedPublicKeyFromJwk(jwk)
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
              publicKeyJwk: jwk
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

export function jwkToPublicKeyBuffer(jwk: JWK): Buffer {
  return compressedPublicKeyFromJwk(jwk)
}