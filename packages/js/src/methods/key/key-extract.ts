import { Buffer } from '../../platform/buffer.js'
import { base58, base64url } from '@scure/base'
import { createError } from '../../error.js'
import { PublicKey } from '../../crypto/keys.js'
import { removeMulticodecPrefix } from '../../crypto/multicodec.js'

export function publicKeyFromMultibaseBody(keyString: string): PublicKey {
  const base58String = keyString.startsWith('z') ? keyString.slice(1) : keyString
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
  return new PublicKey(Buffer.from(raw))
}

export function extractPublicKeyFromDidKeySync(did: string): Buffer | null {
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