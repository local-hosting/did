import { sha256 } from '@noble/hashes/sha2.js'

/** 256-bit digest from a stable label — test harnesses only (not production identities). */
export function sha256Entropy(label: string): Uint8Array {
  return sha256(new TextEncoder().encode(label))
}