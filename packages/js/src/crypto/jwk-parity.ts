import { secp256k1 } from '@noble/curves/secp256k1.js'
import { base64url } from '@scure/base'
import { createError } from '../error.js'
import type { JWK } from '../types/crypto.js'

/** Build compressed secp256k1 public key bytes from JWK (requires `y` when parity matters). */
export function compressedPublicKeyFromJwk(jwk: JWK): Uint8Array {
  if (jwk.kty !== 'EC' || jwk.crv !== 'secp256k1') {
    throw createError('JWK_BADTYPE', 'Unsupported key type - expected secp256k1 EC key')
  }
  if (!jwk.x) {
    throw createError('JWK_NOX', 'JWK must contain x coordinate')
  }
  const x = base64url.decode(jwk.x)
  if (x.length !== 32) {
    throw createError('JWK_COORDS', 'JWK x coordinate must decode to exactly 32 bytes')
  }
  if (jwk.y) {
    const y = base64url.decode(jwk.y)
    if (y.length !== 32) {
      throw createError('JWK_COORDS', 'JWK y coordinate must decode to exactly 32 bytes')
    }
    const prefixed = new Uint8Array(1 + x.length + y.length)
    prefixed[0] = 0x04
    prefixed.set(x, 1)
    prefixed.set(y, 1 + x.length)
    const point = secp256k1.Point.fromBytes(prefixed)
    return new Uint8Array(point.toBytes(true))
  }
  throw createError('JWK_NOY', 'JWK must contain y coordinate for secp256k1 compressed key recovery')
}