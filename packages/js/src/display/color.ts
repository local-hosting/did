import { sha256 } from '@noble/hashes/sha2.js'

/** Deterministic `#rrggbb` from an arbitrary seed string (SHA-256 → first 3 bytes). */
export function colorFromDidSeed(base58Seed: string): string {
  const hash = sha256(new TextEncoder().encode(base58Seed))
  const colorHex = Array.from(hash.slice(0, 3), b => b.toString(16).padStart(2, '0')).join('')
  return `#${colorHex}`
}
