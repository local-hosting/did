import { describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { base64url } from '@scure/base'
import { PrivateKey } from '../../../src/crypto/keys.js'
import { jwkMethod } from '../../../src/methods/jwk/jwk-method.js'
import { parseDidJwk } from '../../../src/methods/jwk/jwk-method.js'

describe('did:jwk method', () => {
  it('resolves a secp256k1 JWK DID document', async () => {
    const pub = await new PrivateKey(Buffer.alloc(32, 1)).toPublicKey()
    const buf = pub.toBuffer()
    const x = buf.slice(1, 33)
    const y = buf.slice(33, 65)
    const jwk = {
      kty: 'EC' as const,
      crv: 'secp256k1' as const,
      x: base64url.encode(x),
      y: base64url.encode(y)
    }
    const did = `did:jwk:${base64url.encode(new TextEncoder().encode(JSON.stringify(jwk)))}`
    expect(parseDidJwk(did).crv).toBe('secp256k1')
    const result = jwkMethod.resolve(did)
    expect(result.didDocument?.id).toBe(did)
    expect(result.didDocument?.verificationMethod?.[0]?.publicKeyJwk?.crv).toBe('secp256k1')
  })

  it('returns invalidDid for non-did:jwk method', () => {
    const result = jwkMethod.resolve('did:user:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH')
    expect(result.didDocument).toBeNull()
    expect(result.didResolutionMetadata.error).toBe('invalidDid')
  })

  it('rejects malformed jwk payload on parse', () => {
    expect(() => parseDidJwk('did:jwk:not-base64url')).toThrow()
  })
})