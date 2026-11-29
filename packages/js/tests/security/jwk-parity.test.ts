import { describe, expect, it } from 'vitest'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { base64url } from '@scure/base'
import { compressedPublicKeyFromJwk } from '../../src/crypto/jwk-parity.ts'
import { PublicKey } from '../../src/crypto/keys.ts'

describe('JWK compressed parity', () => {
  it('recovers odd-y keys when y is present', () => {
    const sk = secp256k1.utils.randomSecretKey()
    const point = secp256k1.getPublicKey(sk, false)
    const x = point.slice(1, 33)
    const y = point.slice(33, 65)
    const jwk = {
      kty: 'EC',
      crv: 'secp256k1',
      x: base64url.encode(x),
      y: base64url.encode(y)
    }
    const compressed = compressedPublicKeyFromJwk(jwk)
    expect(new PublicKey(compressed).toHex()).toBe(
      Buffer.from(secp256k1.getPublicKey(sk, true)).toString('hex')
    )
  })
})