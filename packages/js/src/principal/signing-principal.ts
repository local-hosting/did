import type { SeedInput } from '../types/bytes.js'
import type { EntityKind } from '../types/alias.js'
import type { SigningPrincipal } from '../types/identity.js'
import { PrivateKey, PublicKey, generateKeysFromSeed, normalizeSeed } from '../crypto/keys.js'
import { formatEntityDidFromPublicKey } from '../methods/entity-signing/entity-method.js'
import { getEntitySigningRegistry } from '../methods/entity-signing/registry.js'
import { parseEntityMethodName } from '../methods/entity-signing/alias-entity-kind.js'
import { createError } from '../error.js'

function registeredEntityMethod(kind: EntityKind): string {
  const method = parseEntityMethodName(kind) ?? kind.toLowerCase()
  if (!getEntitySigningRegistry().methods.has(method)) {
    throw createError('ENTITY_KIND', `Unregistered entity signing method: ${kind}`)
  }
  return method
}

/** Entity-signing DID for a public key (`did:<kind>:z…`). Kind must be registered. */
export function entitySigningDidFromPublicKey(publicKey: PublicKey, kind: EntityKind): string {
  const method = registeredEntityMethod(kind)
  return formatEntityDidFromPublicKey(method, publicKey)
}

export async function createSigningPrincipalFromSeed(
  seed: SeedInput,
  kind: EntityKind
): Promise<SigningPrincipal> {
  const seedBuf = normalizeSeed(seed)
  const { privateKey, publicKey } = await generateKeysFromSeed(seedBuf, { entityKind: kind })
  const did = entitySigningDidFromPublicKey(publicKey, kind)
  return { kind, did, publicKey, privateKey }
}

export function createSigningPrincipalFromKeys(
  kind: EntityKind,
  privateKey: PrivateKey,
  publicKey: PublicKey,
  did: string
): SigningPrincipal {
  return { kind, did, publicKey, privateKey }
}
