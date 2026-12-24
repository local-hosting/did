import type { JWTVerificationResult, JWTVerifyOptions, JWTVerifier } from '../types/jwt.js'

const MAX_CACHE_SIZE = 64

type CachedVerification = { result: JWTVerificationResult; expiresAt: number }

const _verifyCache = new Map<string, CachedVerification>()
const _inflightVerify = new Map<string, Promise<JWTVerificationResult>>()

/** Stable per-verifier identity so cache/inflight never cross keys. */
let _nextVerifierCacheId = 1
const _verifierCacheIds = new WeakMap<JWTVerifier, number>()

function verifierCacheId(verifier: JWTVerifier): number {
  let id = _verifierCacheIds.get(verifier)
  if (id === undefined) {
    id = _nextVerifierCacheId++
    _verifierCacheIds.set(verifier, id)
  }
  return id
}

export function freezeVerificationResult(result: JWTVerificationResult): JWTVerificationResult {
  const copy: JWTVerificationResult = {
    valid: result.valid,
    ...(result.error !== undefined ? { error: result.error } : {}),
    ...(result.issuer !== undefined ? { issuer: result.issuer } : {}),
    ...(result.signature !== undefined ? { signature: result.signature } : {}),
    ...(result.payload !== undefined ? { payload: Object.freeze({ ...result.payload }) } : {}),
    ...(result.header !== undefined ? { header: Object.freeze({ ...result.header }) } : {})
  }
  return Object.freeze(copy)
}

export function jwtVerifyCacheKey(
  jwt: string,
  verifier: JWTVerifier,
  options?: JWTVerifyOptions
): string {
  const vid = verifierCacheId(verifier)
  if (options?.audience === undefined && options?.subject === undefined) {
    return `${vid}\0${jwt}`
  }
  // JSON keeps an empty-string binding distinct from an absent one (null).
  const bindings = JSON.stringify([options.audience ?? null, options.subject ?? null])
  return `${vid}\0${jwt}\0${bindings}`
}

export function getCachedVerification(cacheKey: string): JWTVerificationResult | null {
  const entry = _verifyCache.get(cacheKey)
  if (!entry) return null
  if (Date.now() / 1000 >= entry.expiresAt) {
    _verifyCache.delete(cacheKey)
    return null
  }
  return entry.result
}

export function setCachedVerification(cacheKey: string, result: JWTVerificationResult): void {
  const exp = (result.payload?.exp as number | undefined) ?? 0
  if (exp <= 0) return
  if (_verifyCache.size >= MAX_CACHE_SIZE) {
    const oldest = _verifyCache.keys().next().value as string
    _verifyCache.delete(oldest)
  }
  _verifyCache.set(cacheKey, { result: freezeVerificationResult(result), expiresAt: exp })
}

export function getInflightVerification(
  cacheKey: string
): Promise<JWTVerificationResult> | undefined {
  return _inflightVerify.get(cacheKey)
}

export function setInflightVerification(
  cacheKey: string,
  run: Promise<JWTVerificationResult>
): void {
  _inflightVerify.set(cacheKey, run)
}

export function deleteInflightVerification(cacheKey: string): void {
  _inflightVerify.delete(cacheKey)
}

function cacheKeyMatchesJwt(cacheKey: string, jwt: string): boolean {
  const firstSep = cacheKey.indexOf('\0')
  const rest = firstSep === -1 ? cacheKey : cacheKey.slice(firstSep + 1)
  return rest === jwt || rest.startsWith(`${jwt}\0`)
}

/** @internal Read cached verification without verifying. */
export function peekJwtVerificationCache(
  jwt: string,
  verifier: JWTVerifier,
  options?: JWTVerifyOptions
): JWTVerificationResult | null {
  return getCachedVerification(jwtVerifyCacheKey(jwt, verifier, options))
}

/** @internal Clear the verification cache (or entries for one JWT string) — useful in tests */
export function clearVerifyCache(jwt?: string): void {
  if (jwt) {
    for (const key of [..._verifyCache.keys()]) {
      if (cacheKeyMatchesJwt(key, jwt)) _verifyCache.delete(key)
    }
    for (const key of [..._inflightVerify.keys()]) {
      if (cacheKeyMatchesJwt(key, jwt)) _inflightVerify.delete(key)
    }
  } else {
    _verifyCache.clear()
    _inflightVerify.clear()
  }
}
