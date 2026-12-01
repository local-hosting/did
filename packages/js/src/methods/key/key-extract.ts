import { base58 } from '@scure/base'
import { createError } from '../../error.js'
import { PublicKey } from '../../crypto/keys.js'
import { removeMulticodecPrefix } from '../../crypto/multicodec.js'
import { MAX_SIGNING_MULTIBASE_BODY_LEN } from './multibase-limits.js'

export function publicKeyFromMultibaseBody(keyString: string): PublicKey {
  const base58String = keyString.startsWith('z') || keyString.startsWith('Z')
    ? keyString.slice(1)
    : keyString
  if (base58String.length > MAX_SIGNING_MULTIBASE_BODY_LEN) {
    throw createError(
      'DID_KEYLEN',
      `Multibase key body exceeds ${MAX_SIGNING_MULTIBASE_BODY_LEN} characters`
    )
  }
  if (!keyString.startsWith('z') && !keyString.startsWith('Z')) {
    throw createError('DID_MULTIBASE', 'Multibase secp256k1 keys must use base58btc prefix z')
  }
  const decoded = base58.decode(base58String)
  const raw = removeMulticodecPrefix(decoded)
  if (raw.length !== 33 && raw.length !== 65) {
    if (raw.length === 32) {
      throw createError(
        'DID_RAW32',
        '32-byte raw secp256k1 keys require full compressed/uncompressed point; use multicodec payload'
      )
    }
    throw createError('DID_KEYLEN', `Unexpected public key length: ${raw.length}`)
  }
  return new PublicKey(raw)
}

export function extractPublicKeyFromDidKeySync(did: string): Uint8Array | null {
  try {
    if (!did.startsWith('did:key:')) {
      return null
    }
    const keyString = did.replace('did:key:', '')
    const pk = publicKeyFromMultibaseBody(keyString)
    return pk.toBuffer()
  } catch {
    return null
  }
}

export function entityDidToDidKey(did: string): string | null {
  const match = did.match(/^did:[^:]+:(.+)$/)
  if (!match) return null
  return `did:key:${match[1]}`
}