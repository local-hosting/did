/**
 * SHA-256 digest helpers.
 */

import { sha256 } from '@noble/hashes/sha2.js'
import { isBytes } from '@noble/hashes/utils.js'
import { createError } from '../error.js'
import { bytesToHexString } from '../platform/bytes.js'

/** SHA-256 digest of `data`. */
export function sha256Bytes(data: Uint8Array): Uint8Array {
  if (!isBytes(data)) {
    throw createError('CRYPTO_SHA256_INPUT', 'SHA-256 input must be a Uint8Array')
  }
  return sha256(data)
}

/** Lowercase hex SHA-256 digest of `data`. */
export function sha256Hex(data: Uint8Array): string {
  return bytesToHexString(sha256Bytes(data))
}
