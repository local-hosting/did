import { describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { base64url } from '@scure/base'
import { PrivateKey, PublicKey } from '../../../src/crypto/keys.js'
import {
  encodeDidJwkFromPublicKey,
  isDidJwkString,
  jwkMethod,
  jwkToPublicKeyBuffer,
  parseDidJwk
} from '../../../src/methods/jwk/jwk-method.js'

describe('did:jwk encode & parse', () => {
  it('round-trips public key through did:jwk', async () => {
    const pk = new PrivateKey(Buffer.alloc(32, 4))
    const pub = await pk.toPublicKey()
    const did = encodeDidJwkFromPublicKey(pub)
    expect(isDidJwkString(did)).toBe(true)
    const jwk = parseDidJwk(did)
    expect(jwk.crv).toBe('secp256k1')
    const pubFromJwk = new PublicKey(jwkToPublicKeyBuffer(jwk))
    const message = Buffer.from('did:jwk round-trip')
    const sig = await pk.signMessage(message)
    expect(await pubFromJwk.verifyMessage(sig, message)).toBe(true)
    const resolved = jwkMethod.resolve(did)
    expect(resolved.didDocument?.id).toBe(did)
  })

  it('stable URI for same key material', async () => {
    const pk = new PrivateKey(Buffer.alloc(32, 5))
    const pub = await pk.toPublicKey()
    expect(encodeDidJwkFromPublicKey(pub)).toBe(encodeDidJwkFromPublicKey(pub))
  })

  it('rejects malformed did:jwk payloads', () => {
    expect(() => parseDidJwk('did:user:z6Mk')).toThrow()
    expect(() => parseDidJwk('did:jwk:not-base64url')).toThrow()
    expect(() => parseDidJwk('did:jwk:short')).toThrow()
    const badJson = `did:jwk:${base64url.encode(new TextEncoder().encode('not-json'))}`
    expect(() => parseDidJwk(badJson)).toThrow()
    const wrongCrv = `did:jwk:${base64url.encode(
      new TextEncoder().encode(JSON.stringify({ kty: 'EC', crv: 'P-256', x: 'abc' }))
    )}`
    expect(() => parseDidJwk(wrongCrv)).toThrow()
  })

  it('resolve returns invalidDid for bad input', () => {
    const result = jwkMethod.resolve('did:user:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK')
    expect(result.didDocument).toBeNull()
    expect(result.didResolutionMetadata.error).toBe('invalidDid')
  })
})