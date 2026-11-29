/**
 * Cryptographically Secure Random Number Generation
 *
 * Provides secure random bytes using platform-appropriate crypto APIs.
 * Falls back gracefully but NEVER uses Math.random().
 */

import { randomBytes } from '@noble/hashes/utils.js'
import { createError } from '../error.js'

/**
 * Generate cryptographically secure random bytes
 *
 * Uses @noble/hashes randomBytes which:
 * - Uses Web Crypto API in browsers (crypto.getRandomValues)
 * - Uses Node.js crypto.randomBytes in Node
 * - Throws if neither is available (no insecure fallback)
 *
 * @param length - Number of bytes to generate
 * @returns Uint8Array of random bytes
 * @throws If secure random number generator is not available
 *
 * Never falls back to insecure RNG (e.g. Math.random()).
 *
 * @convention ERROR-FAIL-FAST
 */
export function generateSecureRandom(length: number): Uint8Array {
  if (length <= 0 || !Number.isInteger(length)) {
    throw createError('INVALID_LENGTH', `Random bytes length must be a positive integer, got: ${length}`)
  }

  if (length > 65536) {
    throw createError('LENGTH_TOO_LARGE', `Random bytes length too large: ${length} (max: 65536)`)
  }

  try {
    // @noble/hashes randomBytes uses crypto.getRandomValues (browser) or crypto.randomBytes (node)
    // It throws if neither is available - no insecure fallback
    return randomBytes(length)
  } catch (error) {
    throw createError(
      'CRYPTO_UNAVAILABLE',
      `Cryptographically secure random number generator not available: ${error}`
    )
  }
}

/**
 * Generate cryptographically secure random hex string
 *
 * @param byteLength - Number of random bytes (hex string will be 2x this length)
 * @returns Hex string of random bytes
 * @throws If secure random number generator is not available
 *
 * @example
 * ```ts
 * const nonce = generateSecureRandomHex(16) // 32-character hex string
 * ```
 */
export function generateSecureRandomHex(byteLength: number): string {
  const bytes = generateSecureRandom(byteLength)
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}
