import { createError } from '../error.js'

const SECP256K1_PUB_PREFIX = new Uint8Array([0xe7, 0x01])

export function addMulticodecPrefix(raw: Uint8Array, codec = 0xe7): Uint8Array {
  if (codec !== 0xe7) {
    throw createError('MULTICODEC_UNSUPPORTED', `Only secp256k1-pub (0xe7) prefix supported, got ${codec}`)
  }
  const out = new Uint8Array(SECP256K1_PUB_PREFIX.length + raw.length)
  out.set(SECP256K1_PUB_PREFIX, 0)
  out.set(raw, SECP256K1_PUB_PREFIX.length)
  return out
}

export function removeMulticodecPrefix(decoded: Uint8Array): Uint8Array {
  if (decoded.length < 2) {
    throw createError('MULTICODEC_SHORT', 'Multicodec payload too short')
  }
  if (decoded[0] !== 0xe7 || decoded[1] !== 0x01) {
    throw createError('MULTICODEC_REJECT', 'Only secp256k1-pub multicodec (0xe7 0x01) is supported')
  }
  return decoded.subarray(2)
}