import { sha256 } from '@noble/hashes/sha2.js'

export {
  didBase58DisplaySuffix,
  formatSigningDidDisplay,
  formatSigningDidFromWire,
  SIGNING_DID_DISPLAY_SUFFIX_LENGTH,
  truncateSigningDid,
  type SigningDidDisplayMode
} from './signing-did-format.js'

export function truncateDid(did: string, max = 24): string {
  if (did.length <= max) return did
  return `${did.slice(0, Math.floor(max / 2))}…${did.slice(-Math.ceil(max / 2))}`
}

export function colorFromDidSeed(base58Seed: string): string {
  const hash = sha256(new TextEncoder().encode(base58Seed))
  const colorHex = Array.from(hash.slice(0, 3), b => b.toString(16).padStart(2, '0')).join('')
  return `#${colorHex}`
}