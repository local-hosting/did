import { createError } from '../error.js'
import { createResolver, type Resolver } from './create-resolver.js'
import { PublicKey } from '../crypto/keys.js'
import { DID_JWT_KEY_FRAGMENT } from '../jwt/constants.js'
import { extractPublicKeyFromDidKeySync, publicKeyFromMultibaseBody } from '../methods/key/key-extract.js'
import { parseDidJwk, jwkToPublicKeyBuffer } from '../methods/jwk/jwk-method.js'
import { parseEntitySigningDid } from '../methods/entity-signing/entity-signing-did.js'
import type { JWK } from '../types/crypto.js'

/** Lazy default resolver so {@link configureEntitySigningRegistry} is visible after import. */
let defaultResolver: Resolver | null = null

function getDefaultResolver(): Resolver {
  if (!defaultResolver) {
    defaultResolver = createResolver()
  }
  return defaultResolver
}

export async function publicKeyForVerificationMethod(
  did: string,
  kid?: string,
  resolver: Resolver = getDefaultResolver()
): Promise<PublicKey> {
  const vmRef = kid ?? `${did}${DID_JWT_KEY_FRAGMENT}`
  const resolved = await resolver.resolve(did)
  if (!resolved.didDocument?.verificationMethod?.length) {
    throw createError('DID_RESOLVE', 'No verification methods in DID document')
  }
  const vm = resolved.didDocument.verificationMethod.find(v => v.id === vmRef)
  if (!vm) {
    throw createError('DID_VM', `Verification method not found: ${vmRef}`)
  }
  if (vm.publicKeyMultibase) {
    return publicKeyFromMultibaseBody(vm.publicKeyMultibase)
  }
  if (vm.publicKeyJwk) {
    return new PublicKey(jwkToPublicKeyBuffer(vm.publicKeyJwk as JWK))
  }
  throw createError('DID_VM', 'Verification method has no key material')
}

/** Prefer resolve → VM → verify over raw string extraction. */
export function extractPublicKeyForAuth(did: string): PublicKey {
  if (did.startsWith('did:key:')) {
    const buf = extractPublicKeyFromDidKeySync(did)
    if (!buf) throw createError('DID_DECODE_ERROR', 'did:key decode failed')
    return new PublicKey(buf)
  }
  if (did.startsWith('did:jwk:')) {
    return new PublicKey(jwkToPublicKeyBuffer(parseDidJwk(did)))
  }
  const parsed = parseEntitySigningDid(did)
  if (parsed) {
    return publicKeyFromMultibaseBody(parsed.multibaseKey)
  }
  throw createError('DID_INVALID', 'Unsupported DID for authentication')
}
