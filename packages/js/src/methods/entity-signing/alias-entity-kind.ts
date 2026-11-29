import type { EntitySigningRegistry } from './registry.js'
import { getEntitySigningRegistry } from './registry.js'

/** Resolve a method/kind string against the active registry (strict: must be registered). */
export function parseEntityMethodName(
  raw: unknown,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): string | undefined {
  if (typeof raw !== 'string' || raw.length === 0) {
    return undefined
  }
  const lower = raw.trim().toLowerCase()
  const canonical = registry.methodAliases[lower] ?? lower
  return registry.methods.has(canonical) ? canonical : undefined
}

/**
 * Loose label helper: registered methods only, without requiring valid multibase key material.
 * Must not gate authentication — use strict parse + verify for trust decisions.
 */
export function parseEntityMethodNameLoose(
  raw: unknown,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): string | undefined {
  return parseEntityMethodName(raw, registry)
}

/** @deprecated use {@link parseEntityMethodName} */
export const parseAliasEntityKind = parseEntityMethodName