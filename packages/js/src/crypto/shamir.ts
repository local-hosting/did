/**
 * Shamir secret sharing over GF(256) for opaque secret bytes.
 * Apps own share holders and threshold policy.
 */

import { isBytes } from '@noble/hashes/utils.js'
import { createError } from '../error.js'
import { generateSecureRandom } from './random.js'
import type { ShamirShare } from '../types/crypto.js'

const MIN_THRESHOLD = 2
const MAX_SHARES = 255
const MAX_SECRET_LENGTH = 1024
const GF_POLY = 0x1b

function gfMul(left: number, right: number): number {
  let product = 0
  let a = left
  let b = right
  for (let bit = 0; bit < 8; bit++) {
    if (b & 1) product ^= a
    const high = a & 0x80
    a = (a << 1) & 0xff
    if (high) a ^= GF_POLY
    b >>= 1
  }
  return product
}

function gfInv(value: number): number {
  if (value === 0) {
    throw createError('SHAMIR_DIVZERO', 'Cannot invert zero in GF(256)')
  }
  let result = 1
  let base = value
  let exp = 254
  while (exp > 0) {
    if (exp & 1) result = gfMul(result, base)
    base = gfMul(base, base)
    exp >>= 1
  }
  return result
}

function evalPolynomial(coefficients: Uint8Array, x: number): number {
  let y = 0
  for (let i = coefficients.length - 1; i >= 0; i--) {
    y = gfMul(y, x) ^ coefficients[i]!
  }
  return y
}

function assertSplitParams(secret: Uint8Array, threshold: number, shareCount: number): void {
  if (secret.byteLength === 0 || secret.byteLength > MAX_SECRET_LENGTH) {
    throw createError(
      'SHAMIR_SECRET',
      `Secret length must be 1–${MAX_SECRET_LENGTH} bytes, got ${secret.byteLength}`
    )
  }
  if (!Number.isInteger(threshold) || threshold < MIN_THRESHOLD || threshold > MAX_SHARES) {
    throw createError('SHAMIR_THRESHOLD', `Threshold must be an integer ${MIN_THRESHOLD}–${MAX_SHARES}`)
  }
  if (!Number.isInteger(shareCount) || shareCount < threshold || shareCount > MAX_SHARES) {
    throw createError('SHAMIR_SHARE_COUNT', `Share count must be an integer from threshold to ${MAX_SHARES}`)
  }
}

function assertShare(share: ShamirShare): void {
  if (!Number.isInteger(share.index) || share.index < 1 || share.index > MAX_SHARES) {
    throw createError('SHAMIR_SHARE_INDEX', 'Share index must be an integer 1–255')
  }
  if (!Number.isInteger(share.threshold) || share.threshold < MIN_THRESHOLD || share.threshold > MAX_SHARES) {
    throw createError('SHAMIR_THRESHOLD', `Threshold must be an integer ${MIN_THRESHOLD}–${MAX_SHARES}`)
  }
  if (!isBytes(share.value) || share.value.byteLength === 0) {
    throw createError('SHAMIR_SECRET', 'Share value must be a non-empty byte string')
  }
}

/**
 * Split `secret` into `shareCount` shares. Any `threshold` shares reconstruct the secret.
 */
export function splitSecret(secret: Uint8Array, threshold: number, shareCount: number): ShamirShare[] {
  assertSplitParams(secret, threshold, shareCount)
  const shares: ShamirShare[] = Array.from({ length: shareCount }, (_, offset) => ({
    index: offset + 1,
    threshold,
    value: new Uint8Array(secret.byteLength)
  }))

  for (let byteIndex = 0; byteIndex < secret.byteLength; byteIndex++) {
    const coefficients = new Uint8Array(threshold)
    coefficients[0] = secret[byteIndex]!
    const random = generateSecureRandom(threshold - 1)
    coefficients.set(random, 1)
    for (const share of shares) {
      share.value[byteIndex] = evalPolynomial(coefficients, share.index)
    }
  }

  return shares
}

/**
 * Reconstruct the secret from at least `threshold` unique shares.
 */
export function combineShares(shares: readonly ShamirShare[]): Uint8Array {
  if (shares.length === 0) {
    throw createError('SHAMIR_THRESHOLD', 'Combine requires at least the share threshold')
  }
  const first = shares[0]!
  assertShare(first)
  if (shares.length < first.threshold) {
    throw createError(
      'SHAMIR_THRESHOLD',
      `Combine requires at least the share threshold (${first.threshold} shares)`
    )
  }

  const seen = new Set<number>()
  for (const share of shares) {
    assertShare(share)
    if (share.threshold !== first.threshold) {
      throw createError('SHAMIR_THRESHOLD', 'All shares must use the same threshold')
    }
    if (share.value.byteLength !== first.value.byteLength) {
      throw createError('SHAMIR_LENGTH', 'All shares must have the same value length')
    }
    if (seen.has(share.index)) {
      throw createError('SHAMIR_DUPLICATE', `Duplicate share index ${share.index}`)
    }
    seen.add(share.index)
  }

  const used = shares.slice(0, first.threshold)
  const secret = new Uint8Array(first.value.byteLength)
  for (let byteIndex = 0; byteIndex < secret.byteLength; byteIndex++) {
    let recovered = 0
    for (let i = 0; i < used.length; i++) {
      const xi = used[i]!.index
      const yi = used[i]!.value[byteIndex]!
      let lagrange = 1
      for (let j = 0; j < used.length; j++) {
        if (i === j) continue
        const xj = used[j]!.index
        lagrange = gfMul(lagrange, gfMul(xj, gfInv(xi ^ xj)))
      }
      recovered ^= gfMul(yi, lagrange)
    }
    secret[byteIndex] = recovered
  }
  return secret
}
