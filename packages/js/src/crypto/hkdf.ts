/**
 * HKDF-SHA256. Callers supply salt and info; this module does not pick app domain strings.
 */

import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { isBytes } from '@noble/hashes/utils.js'
import { createError } from '../error.js'

const HKDF_SHA256_MAX_LENGTH = 255 * 32

/** Derive `length` bytes with HKDF-SHA256. */
export function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length: number
): Uint8Array {
  if (!isBytes(ikm)) {
    throw createError('CRYPTO_HKDF_IKM', 'HKDF input key material must be a Uint8Array')
  }
  if (!isBytes(salt) || !isBytes(info)) {
    throw createError('CRYPTO_HKDF_SALT', 'HKDF salt and info must be Uint8Array values')
  }
  if (!Number.isInteger(length) || length < 1 || length > HKDF_SHA256_MAX_LENGTH) {
    throw createError(
      'CRYPTO_HKDF_LENGTH',
      `HKDF output length must be an integer from 1 to ${HKDF_SHA256_MAX_LENGTH}`
    )
  }
  return hkdf(sha256, ikm, salt, info, length)
}
