import { createError } from '../error.js'
import {
  base58FromSigningDid,
  extractMultibaseKeyString,
  requireSigningDid
} from '../methods/entity-signing/entity-signing-did.js'
import type { DIDSigningString } from '../types/did.js'

export const SIGNING_DID_DISPLAY_SUFFIX_LENGTH = 4 as const

export type SigningDidDisplayMode = 'full' | 'truncated' | 'multibase'

export function didBase58DisplaySuffix(did: string, length = SIGNING_DID_DISPLAY_SUFFIX_LENGTH): string {
  const base58 = base58FromSigningDid(did)
  if (!base58) return ''
  if (base58.length <= length) return base58
  return base58.slice(-length)
}

/** Compact display for entity signing DIDs (last N base58 chars of key material). */
export function truncateSigningDid(did: string): string {
  const trimmed = did
  if (!trimmed) return did

  if (trimmed.startsWith('did:')) {
    const suffix = didBase58DisplaySuffix(trimmed)
    return suffix || did
  }

  if (trimmed.startsWith('z')) {
    const base58 = trimmed.slice(1)
    if (!base58) return did
    if (base58.length <= SIGNING_DID_DISPLAY_SUFFIX_LENGTH) return base58
    return base58.slice(-SIGNING_DID_DISPLAY_SUFFIX_LENGTH)
  }

  return did
}

export function formatSigningDidDisplay(
  did: DIDSigningString,
  mode: SigningDidDisplayMode = 'truncated'
): string {
  if (mode === 'full') return did
  if (mode === 'truncated') return truncateSigningDid(did)
  const multibase = extractMultibaseKeyString(did)
  return multibase.length > 0 ? multibase : did
}

export function formatSigningDidFromWire(raw: string, mode: SigningDidDisplayMode = 'truncated'): string {
  const trimmed = raw.trim()
  if (!trimmed) return '—'
  try {
    return formatSigningDidDisplay(requireSigningDid(trimmed), mode)
  } catch (err) {
    throw createError('DID_INVALID', err instanceof Error ? err.message : 'Invalid signing DID')
  }
}