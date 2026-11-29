/**
 * Unregistered DID method name used as entity / signing kind (`did:<EntityKind>:z…`).
 * Each app registers the methods it uses via {@link createEntitySigningRegistry}.
 */
export type EntityKind = string

/** @deprecated wire-compat alias */
export type AliasEntityKind = EntityKind

/** Suggested generic kinds — not exhaustive; apps add their own (e.g. `resource`, `session`). */
export const GENERIC_ENTITY_METHODS = ['user', 'agent', 'host', 'worker', 'org'] as const

export type GenericEntityMethod = (typeof GENERIC_ENTITY_METHODS)[number]