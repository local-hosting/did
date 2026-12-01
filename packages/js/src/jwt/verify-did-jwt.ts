import type { JWTVerificationResult, JWTVerifyOptions } from '../types/jwt.js'
import type { Resolver } from '../resolve/create-resolver.js'
import { publicKeyForVerificationMethod } from '../resolve/verify-via-vm.js'
import { JWTUtils } from './jwt-utils.js'
import { createError } from '../error.js'

export type VerifyDidJWTOptions = {
  /** Required audience binding (cross-service replay protection). */
  audience: string
  /** When set, `payload.sub` must equal this value. */
  subject?: string
  /** Optional resolver; defaults to the active entity-signing registry resolver. */
  resolver?: Resolver
  /** Optional verification method id; defaults to header `kid` or `iss#key-1`. */
  kid?: string
}

/**
 * Resolve issuer DID → verification method → cryptographic verify.
 * Prefer this over raw `verifyJWT` when the trust root is a DID document.
 */
export async function verifyDidJWT(
  jwt: string,
  options: VerifyDidJWTOptions
): Promise<JWTVerificationResult> {
  if (!options.audience || typeof options.audience !== 'string') {
    throw createError('JWT_AUD', 'verifyDidJWT requires a non-empty audience')
  }

  const parsed = JWTUtils.parseJWT(jwt, false)
  if (!parsed.valid || !parsed.issuer) {
    return parsed
  }

  const kid =
    options.kid ?? (typeof parsed.header?.kid === 'string' ? parsed.header.kid : undefined)

  let publicKey
  try {
    publicKey = await publicKeyForVerificationMethod(parsed.issuer, kid, options.resolver)
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return { valid: false, error: `DID resolution failed: ${message}` }
  }

  const verifier = {
    verify: async (signature: Uint8Array, message: Uint8Array) =>
      publicKey.verifyMessage(signature, message)
  }

  const verifyOpts: JWTVerifyOptions = {
    audience: options.audience,
    ...(options.subject !== undefined ? { subject: options.subject } : {})
  }
  return JWTUtils.verifyJWT(jwt, verifier, verifyOpts)
}
