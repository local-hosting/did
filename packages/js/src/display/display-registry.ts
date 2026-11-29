import type { AliasWordTriplet } from './alias-triplet.js'
import { colorFromDidSeed } from './color.js'

/**
 * Per-kind alias profile. Apps register only the kinds they use.
 *
 * @example
 * ```ts
 * {
 *   wordlists: [adjectives, colors, animals],
 *   seedIncludesKind: false, // user-style: hash base58 only
 *   dedupSlots: false
 * }
 * ```
 */
export type AliasKindProfile = {
  wordlists: AliasWordTriplet
  /**
   * When true, hash seed is `${kind}:${base58}` (resource/agent/…).
   * When false, hash seed is bare base58 (classic user animal names).
   * Default: `true` unless kind is `user`.
   */
  seedIncludesKind?: boolean
  /** Dedup words across the three slots. Default: same as {@link seedIncludesKind}. */
  dedupSlots?: boolean
}

export type DisplayRegistry = {
  /** Kind → alias profile (method names match entity-signing methods). */
  readonly profilesByKind: ReadonlyMap<string, AliasKindProfile>
  /** Used when DID kind has no registered profile. */
  readonly fallback: AliasKindProfile
  /** Default kind when DID method cannot be resolved. */
  readonly defaultKind: string
  /** Color from base58 (or full DID) seed. */
  readonly colorFromSeed: (seed: string) => string
}

export type CreateDisplayRegistryOptions = {
  /** Profiles keyed by entity kind / DID method (`user`, `device`, …). */
  profilesByKind?: Readonly<Record<string, AliasKindProfile>>
  /** Required fallback when kind is unknown. */
  fallback: AliasKindProfile
  /** Default kind label for unresolved DIDs (default `user`). */
  defaultKind?: string
  /** Override default SHA-256 hex color. */
  colorFromSeed?: (seed: string) => string
}

function normalizeKind(kind: string): string {
  return kind.trim().toLowerCase()
}

function freezeProfile(profile: AliasKindProfile): AliasKindProfile {
  return Object.freeze({
    wordlists: profile.wordlists,
    ...(profile.seedIncludesKind !== undefined ? { seedIncludesKind: profile.seedIncludesKind } : {}),
    ...(profile.dedupSlots !== undefined ? { dedupSlots: profile.dedupSlots } : {})
  })
}

/** Build an immutable display registry (does not activate it). */
export function createDisplayRegistry(options: CreateDisplayRegistryOptions): DisplayRegistry {
  const map = new Map<string, AliasKindProfile>()
  for (const [raw, profile] of Object.entries(options.profilesByKind ?? {})) {
    const kind = normalizeKind(raw)
    if (!kind) continue
    map.set(kind, freezeProfile(profile))
  }
  const defaultKind = normalizeKind(options.defaultKind ?? 'user') || 'user'
  return Object.freeze({
    profilesByKind: map,
    fallback: freezeProfile(options.fallback),
    defaultKind,
    colorFromSeed: options.colorFromSeed ?? colorFromDidSeed
  })
}

/**
 * Merge profiles onto a base registry (app extends a shared default).
 * Later profiles win on kind collision; `fallback` / `defaultKind` / `colorFromSeed`
 * come from `extension` when provided, else `base`.
 */
export function extendDisplayRegistry(
  base: DisplayRegistry,
  extension: {
    profilesByKind?: Readonly<Record<string, AliasKindProfile>>
    fallback?: AliasKindProfile
    defaultKind?: string
    colorFromSeed?: (seed: string) => string
  }
): DisplayRegistry {
  const merged: Record<string, AliasKindProfile> = {}
  for (const [kind, profile] of base.profilesByKind) {
    merged[kind] = profile
  }
  for (const [kind, profile] of Object.entries(extension.profilesByKind ?? {})) {
    merged[normalizeKind(kind)] = profile
  }
  return createDisplayRegistry({
    profilesByKind: merged,
    fallback: extension.fallback ?? base.fallback,
    defaultKind: extension.defaultKind ?? base.defaultKind,
    colorFromSeed: extension.colorFromSeed ?? base.colorFromSeed
  })
}

/** Minimal built-in lists so the package works before an app registers a profile. */
const BUILTIN_SLOT = Object.freeze([
  'alpha',
  'bravo',
  'charlie',
  'delta',
  'echo',
  'foxtrot',
  'golf',
  'hotel'
]) as readonly string[]

const BUILTIN_FALLBACK: AliasKindProfile = Object.freeze({
  wordlists: [BUILTIN_SLOT, BUILTIN_SLOT, BUILTIN_SLOT] as AliasWordTriplet,
  seedIncludesKind: false,
  dedupSlots: false
})

export const DEFAULT_DISPLAY_REGISTRY: DisplayRegistry = createDisplayRegistry({
  fallback: BUILTIN_FALLBACK,
  defaultKind: 'user',
  profilesByKind: {
    user: { wordlists: BUILTIN_FALLBACK.wordlists, seedIncludesKind: false, dedupSlots: false }
  }
})

let activeRegistry: DisplayRegistry = DEFAULT_DISPLAY_REGISTRY

export function getDisplayRegistry(): DisplayRegistry {
  return activeRegistry
}

/** Activate a display registry (typically once at app startup). */
export function configureDisplayRegistry(registry: DisplayRegistry): void {
  activeRegistry = registry
}

export function resolveAliasKindProfile(
  kind: string,
  registry: DisplayRegistry = getDisplayRegistry()
): AliasKindProfile {
  const normalized = normalizeKind(kind)
  return registry.profilesByKind.get(normalized) ?? registry.fallback
}

export function effectiveSeedIncludesKind(kind: string, profile: AliasKindProfile): boolean {
  if (profile.seedIncludesKind !== undefined) return profile.seedIncludesKind
  return normalizeKind(kind) !== 'user'
}

export function effectiveDedupSlots(kind: string, profile: AliasKindProfile): boolean {
  if (profile.dedupSlots !== undefined) return profile.dedupSlots
  return effectiveSeedIncludesKind(kind, profile)
}
