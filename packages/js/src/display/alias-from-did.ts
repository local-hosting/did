import { createError } from '../error.js'
import { base58FromSigningDid, parseEntitySigningDid } from '../methods/entity-signing/entity-signing-did.js'
import { generateAliasFromTriplet, aliasToName } from './alias-triplet.js'
import type { AliasWordTriplet } from './alias-triplet.js'
import {
  effectiveDedupSlots,
  effectiveSeedIncludesKind,
  getDisplayRegistry,
  resolveAliasKindProfile,
  type AliasKindProfile,
  type DisplayRegistry
} from './display-registry.js'

export type AliasFromDidOptions = {
  /** Force kind (otherwise from DID method / registry default). */
  kind?: string
  /** Override wordlists for this call only. */
  wordlists?: AliasWordTriplet
  /** Override full kind profile for this call only. */
  profile?: AliasKindProfile
  /** Use a specific registry instead of the active one. */
  registry?: DisplayRegistry
}

function assertDidString(didString: string): void {
  if (!didString || typeof didString !== 'string') {
    throw createError('DID_NOSTRING', 'DID string must be a non-empty string')
  }
  if (!didString.startsWith('did:')) {
    throw createError('DID_BADPREFIX', `Invalid DID format: ${didString} - must start with 'did:'`)
  }
  if (didString === 'did:' || !didString.includes(':', 4)) {
    throw createError(
      'DID_BADFORMAT',
      `Invalid DID format: ${didString} - must include method and identifier`
    )
  }
}

function resolveKind(didString: string, options: AliasFromDidOptions, registry: DisplayRegistry): string {
  if (options.kind && options.kind.trim()) {
    return options.kind.trim().toLowerCase()
  }
  const parsed = parseEntitySigningDid(didString)
  if (parsed?.entityKind) {
    return parsed.entityKind.toLowerCase()
  }
  return registry.defaultKind
}

function aliasSeedForDid(didString: string, kind: string, seedIncludesKind: boolean): string {
  const base58 = base58FromSigningDid(didString)
  if (base58 && base58.length > 0 && didString.includes(':z')) {
    return seedIncludesKind ? `${kind}:${base58}` : base58
  }
  // Non-multibase / opaque DIDs — hash the full string (optionally kind-prefixed).
  return seedIncludesKind ? `${kind}:${didString}` : didString
}

/**
 * Deterministic `word-word-word` alias from a DID using the active {@link DisplayRegistry}.
 *
 * Apps call {@link configureDisplayRegistry} once with their kind → wordlist map.
 * Per-call overrides (`kind`, `wordlists`, `profile`) support tests and one-offs.
 */
export function aliasFromDid(didString: string, options: AliasFromDidOptions = {}): string {
  assertDidString(didString)
  if (didString.startsWith('did:jwk:')) {
    throw createError('DID_UNSUPPORTED', 'did:jwk format not supported for alias generation')
  }

  const registry = options.registry ?? getDisplayRegistry()
  const kind = resolveKind(didString, options, registry)
  const baseProfile = options.profile ?? resolveAliasKindProfile(kind, registry)
  const profile: AliasKindProfile = options.wordlists
    ? { ...baseProfile, wordlists: options.wordlists }
    : baseProfile

  const seedIncludesKind = effectiveSeedIncludesKind(kind, profile)
  const dedupSlots = effectiveDedupSlots(kind, profile)
  const seed = aliasSeedForDid(didString, kind, seedIncludesKind)

  try {
    return generateAliasFromTriplet(seed, profile.wordlists, { dedupSlots })
  } catch (error) {
    throw createError(
      'DID_NAMEFAIL',
      `Failed to generate name from DID: ${error instanceof Error ? error.message : String(error)}`
    )
  }
}

export function nameFromDid(didString: string, options: AliasFromDidOptions = {}): string {
  return aliasToName(aliasFromDid(didString, options))
}

/**
 * Deterministic `#rrggbb` from a DID (base58 key material when present).
 * Uses {@link DisplayRegistry.colorFromSeed} so apps can plug alternate palettes.
 */
export function colorFromDid(didString: string, options: { registry?: DisplayRegistry } = {}): string {
  assertDidString(didString)
  const registry = options.registry ?? getDisplayRegistry()
  const base58 = base58FromSigningDid(didString)
  const seed = base58 && base58 !== didString && base58.length >= 6 ? base58 : didString
  return registry.colorFromSeed(seed)
}

export { aliasToName }
