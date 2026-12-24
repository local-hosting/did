/**
 * Symmetric AES-256-GCM for pre-shared 32-byte keys (DEK-style encryption).
 * For ECDH to one recipient public key, use {@link PrivateKey.encryptForRecipient}.
 */

import { createError } from '../error.js'
import {
  decodeBase64ToBytes,
  encodeBytesToBase64,
  utf8Decode,
  utf8Encode
} from '../platform/bytes.js'
import type { SharedKeyCiphertext } from '../types/crypto.js'

const AES_GCM_IV_LENGTH = 12
const AES_GCM_TAG_LENGTH_BYTES = 16
const AES_KEY_LENGTH = 32

function sharedKeyBytes(key: Uint8Array): Uint8Array {
  if (key.byteLength !== AES_KEY_LENGTH) {
    throw createError('CRYPTO_SHARED_KEYLEN', `Shared encryption key must be exactly ${AES_KEY_LENGTH} bytes`)
  }
  return key
}

function aadBytes(aad?: Uint8Array): Uint8Array {
  return aad ?? new Uint8Array(0)
}

function toKeyBytes(key: Uint8Array): Uint8Array {
  return sharedKeyBytes(key instanceof Uint8Array ? key : new Uint8Array(key))
}

function decodeRequiredBase64(field: string, value: string, label: string): Uint8Array {
  if (typeof value !== 'string' || value.length === 0) {
    throw createError('CRYPTO_SHARED_FIELD', `${label}: ${field} must be a non-empty base64 string`)
  }
  try {
    const buf = decodeBase64ToBytes(value)
    if (buf.length === 0 && value.length > 0) {
      throw createError('CRYPTO_SHARED_BASE64', `${label}: invalid base64 for ${field}`)
    }
    return buf
  } catch (error) {
    if (error instanceof Error && 'code' in error) {
      throw error
    }
    throw createError('CRYPTO_SHARED_BASE64', `${label}: invalid base64 for ${field}`)
  }
}

function decodeCtBase64(value: string, label: string): Uint8Array {
  if (typeof value !== 'string') {
    throw createError('CRYPTO_SHARED_FIELD', `${label}: ct must be a string`)
  }
  if (value.length === 0) {
    return new Uint8Array(0)
  }
  return decodeRequiredBase64('ct', value, label)
}

function plaintextBytes(plaintext: string | Uint8Array): Uint8Array {
  return typeof plaintext === 'string' ? utf8Encode(plaintext) : plaintext
}

function isCryptoCodeError(error: unknown): error is Error & { code: string } {
  return (
    error instanceof Error &&
    'code' in error &&
    typeof (error as Error & { code?: string }).code === 'string' &&
    (error as Error & { code: string }).code.startsWith('CRYPTO_')
  )
}

function parseSharedKeyCiphertext(
  ciphertext: SharedKeyCiphertext,
  label: string
): { iv: Uint8Array; ct: Uint8Array; tag: Uint8Array } {
  const iv = decodeRequiredBase64('iv', ciphertext.iv, label)
  const ct = decodeCtBase64(ciphertext.ct, label)
  const tag = decodeRequiredBase64('tag', ciphertext.tag, label)

  if (iv.length !== AES_GCM_IV_LENGTH) {
    throw createError('CRYPTO_SHARED_IV', `IV must be exactly ${AES_GCM_IV_LENGTH} bytes after base64 decode`)
  }
  if (tag.length !== AES_GCM_TAG_LENGTH_BYTES) {
    throw createError(
      'CRYPTO_SHARED_TAGLEN',
      `Auth tag must be exactly ${AES_GCM_TAG_LENGTH_BYTES} bytes after base64 decode`
    )
  }

  return { iv, ct, tag }
}

/**
 * AES-256-GCM encrypt using a shared 32-byte key.
 */
export async function encryptWithSharedKey(
  key: Uint8Array,
  plaintext: string | Uint8Array,
  aad?: Uint8Array
): Promise<SharedKeyCiphertext> {
  const keyBytes = toKeyBytes(key)
  const aadBuf = aadBytes(aad)
  const messageBuffer = plaintextBytes(plaintext)

  try {
    const iv = new Uint8Array(AES_GCM_IV_LENGTH)
    globalThis.crypto.getRandomValues(iv)

    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      keyBytes as BufferSource,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    )

    const combined = new Uint8Array(
      await globalThis.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          tagLength: 128,
          additionalData: aadBuf as BufferSource
        },
        cryptoKey,
        messageBuffer as BufferSource
      )
    )

    if (combined.byteLength < AES_GCM_TAG_LENGTH_BYTES) {
      throw createError('CRYPTO_SHARED_ENCRYPT', 'AES-GCM output shorter than auth tag')
    }

    const ct = combined.subarray(0, combined.byteLength - AES_GCM_TAG_LENGTH_BYTES)
    const tag = combined.subarray(combined.byteLength - AES_GCM_TAG_LENGTH_BYTES)

    return {
      iv: encodeBytesToBase64(iv),
      ct: encodeBytesToBase64(ct),
      tag: encodeBytesToBase64(tag)
    }
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error)
    if (isCryptoCodeError(error)) {
      throw error
    }
    throw createError('CRYPTO_SHARED_ENCRYPT', `Shared-key encryption failed: ${errorMessage}`)
  }
}

/**
 * Decrypt a payload produced by {@link encryptWithSharedKey} to raw bytes (any plaintext encoding).
 */
export async function decryptWithSharedKeyToBytes(
  key: Uint8Array,
  ciphertext: SharedKeyCiphertext,
  aad?: Uint8Array
): Promise<Uint8Array> {
  const keyBytes = toKeyBytes(key)
  const aadBuf = aadBytes(aad)
  const { iv, ct, tag } = parseSharedKeyCiphertext(ciphertext, 'SharedKeyCiphertext')

  const combined = new Uint8Array(ct.length + tag.length)
  combined.set(ct, 0)
  combined.set(tag, ct.length)

  try {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      keyBytes as BufferSource,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    )

    const plaintext = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv as BufferSource,
        tagLength: 128,
        additionalData: aadBuf as BufferSource
      },
      cryptoKey,
      combined as BufferSource
    )

    return new Uint8Array(plaintext)
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error)
    if (isCryptoCodeError(error)) {
      throw error
    }
    throw createError('CRYPTO_SHARED_DECRYPT', `Shared-key decryption failed: ${errorMessage}`)
  }
}

/**
 * Decrypt a UTF-8 text payload produced by {@link encryptWithSharedKey}. Throws when the
 * plaintext is not valid UTF-8 — use {@link decryptWithSharedKeyToBytes} for binary payloads.
 */
export async function decryptWithSharedKey(
  key: Uint8Array,
  ciphertext: SharedKeyCiphertext,
  aad?: Uint8Array
): Promise<string> {
  const plaintext = await decryptWithSharedKeyToBytes(key, ciphertext, aad)
  try {
    return utf8Decode(plaintext)
  } catch {
    throw createError(
      'CRYPTO_SHARED_DECRYPT',
      'Shared-key decryption failed: plaintext is not valid UTF-8; use decryptWithSharedKeyToBytes'
    )
  }
}