import type { EntityKind } from '../types/alias.js'
import type { SigningPrincipal } from '../types/identity.js'
import { PrivateKey, PublicKey, generateKeysFromSeed, normalizeSeed } from '../crypto/keys.js'
import { addMulticodecPrefix } from '../crypto/multicodec.js'
import { formatEntityDidUri, multibaseKeyIdFromPublicKey } from '../methods/entity-signing/entity-signing-did.js'
import { getEntitySigningRegistry } from '../methods/entity-signing/registry.js'
import { parseEntityMethodName } from '../methods/entity-signing/alias-entity-kind.js'
import { createError } from '../error.js'

export async function createSigningPrincipalFromSeed(
  seed: Buffer | Uint8Array | string,
  kind: EntityKind
): Promise<SigningPrincipal> {
  const method = parseEntityMethodName(kind) ?? kind.toLowerCase()
  if (!getEntitySigningRegistry().methods.has(method)) {
    throw createError('ENTITY_KIND', `Unregistered entity signing method: ${kind}`)
  }
  const seedBuf = normalizeSeed(seed)
  const { privateKey, publicKey } = await generateKeysFromSeed(seedBuf, { entityKind: kind })
  const multibase = multibaseKeyIdFromPublicKey(publicKey, addMulticodecPrefix)
  const did = formatEntityDidUri(method, multibase)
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