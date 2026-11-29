import { base64url } from '@scure/base'
import type { DidMethod, DidResolutionResult } from '../../types/method.js'
import type { JWK } from '../../types/crypto.js'
import { compressedPublicKeyFromJwk } from '../../crypto/jwk-parity.js'
import type { PublicKey } from '../../crypto/keys.js'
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

/** Compressed secp256k1 public key bytes (33 bytes). Name retained for callers. */
export function jwkToPublicKeyBuffer(jwk: JWK): Uint8Array {
  return compressedPublicKeyFromJwk(jwk)
}

/** Build secp256k1 JWK JSON from an uncompressed public key buffer (0x04 ‖ x ‖ y). */
export function publicKeyToJwk(publicKey: PublicKey): JWK {
  const buf = publicKey.toBuffer()
  if (buf.length !== 65 || buf[0] !== 0x04) {
    throw createError('JWK_PUBLIC_KEY', 'Expected 65-byte uncompressed secp256k1 public key')
  }
  return {
    kty: 'EC',
    crv: 'secp256k1',
    x: base64url.encode(buf.subarray(1, 33)),
    y: base64url.encode(buf.subarray(33, 65)),
    use: 'sig',
    alg: 'ES256K'
  }
}

export function encodeDidJwkFromPublicKey(publicKey: PublicKey): string {
  const jwk = publicKeyToJwk(publicKey)
  const payload = base64url.encode(new TextEncoder().encode(JSON.stringify(jwk)))
  return `did:jwk:${payload}`
}

export function isDidJwkString(did: string): boolean {
  return did.startsWith('did:jwk:')
}