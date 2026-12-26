/**
 * PBKDF2-HMAC-SHA256. Callers supply password, salt, iterations, and output length.
 */

import { isBytes } from '@noble/hashes/utils.js'
import { createError } from '../error.js'

const PBKDF2_MAX_LENGTH = 1024
const PBKDF2_MAX_ITERATIONS = 10_000_000

/** Derive `length` bytes with PBKDF2-HMAC-SHA256. */
export async function pbkdf2Sha256(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
  length: number
): Promise<Uint8Array> {
  if (!isBytes(password) || !isBytes(salt)) {
    throw createError('CRYPTO_PBKDF2_INPUT', 'PBKDF2 password and salt must be Uint8Array values')
  }
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > PBKDF2_MAX_ITERATIONS) {
    throw createError(
      'CRYPTO_PBKDF2_ITERATIONS',
      `PBKDF2 iterations must be an integer from 1 to ${PBKDF2_MAX_ITERATIONS}`
    )
  }
  if (!Number.isInteger(length) || length < 1 || length > PBKDF2_MAX_LENGTH) {
    throw createError(
      'CRYPTO_PBKDF2_LENGTH',
      `PBKDF2 output length must be an integer from 1 to ${PBKDF2_MAX_LENGTH}`
    )
  }

  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    password as BufferSource,
    'PBKDF2',
    false,
    ['deriveBits']
  )
  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256'
    },
    baseKey,
    length * 8
  )
  return new Uint8Array(bits)
}
