import { GENERIC_ENTITY_METHODS } from '../../types/alias.js'

export type EntitySigningRegistry = {
  /** Registered unregistered DID method names (entity kinds). */
  readonly methods: ReadonlySet<string>
  /** Map alternate method strings to a registered name (e.g. `server` → `host`). */
  readonly methodAliases: Readonly<Record<string, string>>
  /**
   * Methods whose full DID should normalize to bare base58 for storage keys (app policy).
   * Not set in the generic default — consumers opt in (e.g. a `resource` storage method).
   */
  readonly bareBase58StorageMethods: ReadonlySet<string>
  /** Optional per-kind HKDF info strings (wire-stable derivations). */
  readonly hkdfInfoV1: Readonly<Record<string, string>>
  /** Optional HKDF salt for seed → signing key (v1); defaults to package `ENTITY_SIGNING_KEY_HKDF_SALT_V1`. */
  readonly hkdfSaltV1?: string
}

export type CreateEntitySigningRegistryOptions = {
  methods: readonly string[]
  methodAliases?: Record<string, string>
  bareBase58StorageMethods?: readonly string[]
  hkdfInfoV1?: Record<string, string>
  hkdfSaltV1?: string
}

export function createEntitySigningRegistry(
  options: CreateEntitySigningRegistryOptions
): EntitySigningRegistry {
  const methods = new Set(options.methods.map(m => m.trim().toLowerCase()).filter(Boolean))
  if (methods.size === 0) {
    throw new Error('entity signing registry requires at least one method name')
  }
  const methodAliases: Record<string, string> = {}
  for (const [raw, canonical] of Object.entries(options.methodAliases ?? {})) {
    methodAliases[raw.toLowerCase()] = canonical.toLowerCase()
  }
  const bare = new Set((options.bareBase58StorageMethods ?? []).map(m => m.toLowerCase()))
  const hkdfSaltV1 =
    typeof options.hkdfSaltV1 === 'string' && options.hkdfSaltV1.trim().length > 0
      ? options.hkdfSaltV1.trim()
      : undefined
  const hkdfInfoV1: Record<string, string> = {}
  for (const [kind, info] of Object.entries(options.hkdfInfoV1 ?? {})) {
    if (!info) {
      throw new Error(`entity signing registry hkdfInfoV1["${kind}"] must be non-empty`)
    }
    hkdfInfoV1[kind] = info
  }
  return {
    methods,
    methodAliases,
    bareBase58StorageMethods: bare,
    hkdfInfoV1: Object.freeze(hkdfInfoV1),
    ...(hkdfSaltV1 ? { hkdfSaltV1 } : {})
  }
}

export const DEFAULT_ENTITY_SIGNING_REGISTRY = createEntitySigningRegistry({
  methods: [...GENERIC_ENTITY_METHODS],
  methodAliases: { server: 'host', bot: 'agent' }
})

let activeRegistry: EntitySigningRegistry = DEFAULT_ENTITY_SIGNING_REGISTRY

export function getEntitySigningRegistry(): EntitySigningRegistry {
  return activeRegistry
}

export function configureEntitySigningRegistry(registry: EntitySigningRegistry): void {
  activeRegistry = registry
}