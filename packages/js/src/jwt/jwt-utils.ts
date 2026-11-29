import { Buffer } from '../platform/buffer.js'
import { parseExpiresInStrict } from './time.js'
import { createError } from '../error.js'
import { base64url } from '@scure/base'
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js'

// Import types from centralized location
import type { JWTOptions, JWTVerificationResult, JWTVerifyOptions } from '../types/jwt.js'
import type { JWTSigner, JWTVerifier } from '../types/jwt.js'

// Re-export types for external use
export type { JWTOptions, JWTVerificationResult, JWTVerifyOptions }
export type { JWTSigner, JWTVerifier }

/**
 * Domain separator + version prefix for challenge-response messages.
 *
 * Prefixing every challenge payload with this string ensures a signature
 * produced over an `Authentication Challenge` cannot be replayed as a
 * ledger entry, sync envelope, JWT, or access proof. Any change to the
 * challenge-message layout MUST bump this version.
 */
export const CHALLENGE_SIGNING_PREFIX = 'TR_CHALLENGE_V1'

// Re-exported from constants.ts so every producer/verifier agrees on the
// exact fragment (DID docs, JWK exports, JWT headers).
export { DID_JWT_KEY_FRAGMENT } from './constants.js'
import { DID_JWT_KEY_FRAGMENT as _DID_JWT_KEY_FRAGMENT } from './constants.js'

// ---------------------------------------------------------------------------
// JWT verification cache — avoids re-verifying (and re-emitting events for)
// the same token within its lifetime.  Keyed by the raw JWT string; evicted
// when the token's `exp` passes or the cache exceeds MAX_CACHE_SIZE entries.
// ---------------------------------------------------------------------------

const MAX_CACHE_SIZE = 64

type CachedVerification = { result: JWTVerificationResult; expiresAt: number }

const _verifyCache = new Map<string, CachedVerification>()
const _inflightVerify = new Map<string, Promise<JWTVerificationResult>>()

function getCachedVerification(jwt: string): JWTVerificationResult | null {
  const entry = _verifyCache.get(jwt)
  if (!entry) return null
  if (Date.now() / 1000 >= entry.expiresAt) {
    _verifyCache.delete(jwt)
    return null
  }
  return entry.result
}

function setCachedVerification(jwt: string, result: JWTVerificationResult): void {
  const exp = (result.payload?.exp as number | undefined) ?? 0
  if (exp <= 0) return
  if (_verifyCache.size >= MAX_CACHE_SIZE) {
    const oldest = _verifyCache.keys().next().value as string
    _verifyCache.delete(oldest)
  }
  _verifyCache.set(jwt, { result, expiresAt: exp })
}

/** @internal Read cached verification without verifying (shared with DID JWT path). */
export function peekJwtVerificationCache(jwt: string): JWTVerificationResult | null {
  return getCachedVerification(jwt)
}

/** @internal Clear the verification cache (or a single entry) — useful in tests */
export function clearVerifyCache(jwt?: string): void {
  if (jwt) {
    _verifyCache.delete(jwt)
    _inflightVerify.delete(jwt)
  } else {
    _verifyCache.clear()
    _inflightVerify.clear()
  }
}

function parseJwtInvalid(error: string): JWTVerificationResult {
  return { valid: false, error }
}

function parseJwtDecodeJsonPart(
  encoded: string,
  partName: 'header' | 'payload'
): { ok: false; error: string } | { ok: true; data: Record<string, unknown> } {
  try {
    const padded = encoded + '='.repeat((4 - (encoded.length % 4)) % 4)
    const bytes = base64url.decode(padded)
    const data = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
    return { ok: true, data }
  } catch {
    return {
      ok: false,
      error:
        partName === 'header' ? 'Invalid JWT header: cannot decode' : 'Invalid JWT payload: cannot decode'
    }
  }
}

function validateJwtHeaderShape(header: Record<string, unknown>): JWTVerificationResult | null {
  if (header.alg !== 'ES256K') {
    return parseJwtInvalid(`Unsupported algorithm: ${String(header.alg)}. Only ES256K is supported`)
  }
  if (header.typ !== undefined && header.typ !== 'JWT') {
    return parseJwtInvalid(`Unsupported JWT typ: ${String(header.typ)}. Expected JWT or omit typ`)
  }
  return null
}

function validateJwtPayloadAndIssuer(
  payload: Record<string, unknown>
): { ok: false; err: JWTVerificationResult } | { ok: true; issuer: string } {
  if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
    return { ok: false, err: parseJwtInvalid('JWT payload must include a non-empty string sub') }
  }
  if (typeof payload.aud !== 'string' || payload.aud.length === 0) {
    return { ok: false, err: parseJwtInvalid('JWT payload must include a non-empty string aud') }
  }
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= 0) {
    return { ok: false, err: parseJwtInvalid('JWT payload must include a numeric exp (Unix seconds)') }
  }

  if (typeof payload.iss !== 'string' || payload.iss.length === 0) {
    return { ok: false, err: parseJwtInvalid('JWT payload must include a non-empty string iss') }
  }

  if (payload.iss !== payload.sub) {
    return { ok: false, err: parseJwtInvalid('JWT iss must equal sub') }
  }

  if (typeof payload.jti !== 'string' || payload.jti.length === 0) {
    return { ok: false, err: parseJwtInvalid('JWT payload must include a non-empty string jti') }
  }

  const issuer = payload.iss

  if (issuer.length < 3 || issuer.length > 500) {
    return {
      ok: false,
      err: parseJwtInvalid(`Invalid issuer length: ${issuer.length}. Expected between 3-500 characters`)
    }
  }

  return { ok: true, issuer }
}

function validateJwtKidHeader(header: Record<string, unknown>, issuer: string): JWTVerificationResult | null {
  if (header.kid === undefined) {
    return parseJwtInvalid('JWT header must include kid')
  }
  if (typeof header.kid !== 'string' || header.kid.length === 0) {
    return parseJwtInvalid('Invalid JWT header: kid must be a non-empty string')
  }
  const expectedKid = `${issuer}${_DID_JWT_KEY_FRAGMENT}`
  if (header.kid !== expectedKid) {
    return parseJwtInvalid(
      `JWT header kid (${header.kid}) must equal issuer DID with ${_DID_JWT_KEY_FRAGMENT} (${expectedKid})`
    )
  }
  return null
}

function jwtVerifyCacheKey(jwt: string, options?: JWTVerifyOptions): string {
  if (!options?.audience && !options?.subject) {
    return jwt
  }
  return `${jwt}\0aud:${options.audience ?? ''}\0sub:${options.subject ?? ''}`
}

function validateJwtVerifyBindings(
  payload: Record<string, unknown> | undefined,
  options?: JWTVerifyOptions
): JWTVerificationResult | null {
  if (!options) {
    return null
  }
  if (options.audience !== undefined) {
    if (typeof payload?.aud !== 'string' || payload.aud !== options.audience) {
      return parseJwtInvalid(
        `JWT audience mismatch: expected ${options.audience}, got ${String(payload?.aud)}`
      )
    }
  }
  if (options.subject !== undefined) {
    if (typeof payload?.sub !== 'string' || payload.sub !== options.subject) {
      return parseJwtInvalid(
        `JWT subject mismatch: expected ${options.subject}, got ${String(payload?.sub)}`
      )
    }
  }
  return null
}

/** Reject CR/LF so challenge line parsers cannot be spoofed via injected fields. */
function assertChallengeFieldSafe(label: string, value: string): void {
  if (/[\r\n]/.test(value)) {
    throw createError('JWT_CHALLENGE', `${label} must not contain CR or LF`)
  }
}

function validateJwtExpiryAndIat(payload: Record<string, unknown>): JWTVerificationResult | null {
  const exp = payload.exp
  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    return parseJwtInvalid('JWT payload must include a numeric exp (Unix seconds)')
  }
  const now = Math.floor(Date.now() / 1000)
  if (exp < now) {
    return parseJwtInvalid('JWT has expired')
  }
  if (payload.iat !== undefined) {
    if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
      return parseJwtInvalid('JWT payload iat must be a finite number when present')
    }
    if (payload.iat > now + 60) {
      return parseJwtInvalid('JWT issued in the future')
    }
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      return parseJwtInvalid('JWT payload nbf must be a finite number when present')
    }
    // Same 60s leeway as iat for modest clock skew between issuer and verifier.
    if (payload.nbf > now + 60) {
      return parseJwtInvalid('JWT is not yet valid (nbf is in the future)')
    }
  }
  const iat = payload.iat
  if (typeof iat !== 'number' || !Number.isFinite(iat)) {
    return parseJwtInvalid('JWT payload must include a numeric iat (Unix seconds)')
  }
  const maxLifetimeSec = 60 * 60 * 24 * 30
  if (exp - iat > maxLifetimeSec) {
    return parseJwtInvalid(`JWT lifetime (exp - iat) exceeds ${maxLifetimeSec} seconds`)
  }
  return null
}

/** Map JWT `sub` / `aud` claims to canonical event fields (`did`, `audience`). */
function jwtClaimsToSignatureVerifiedFields(
  payload: Record<string, unknown> | undefined
): Record<string, unknown> {
  const fields: Record<string, unknown> = {}
  const sub = payload?.sub
  const aud = payload?.aud
  if (typeof sub === 'string' && sub.length > 0) {
    fields.did = sub
  }
  if (typeof aud === 'string' && aud.length > 0) {
    fields.audience = aud
  }
  return fields
}

async function verifyJwtSignatureBytes(
  jwt: string,
  verifier: JWTVerifier,
  payload: Record<string, unknown> | undefined
): Promise<{ ok: true } | { ok: false; result: JWTVerificationResult }> {
  try {
    const parts = jwt.split('.')
    const [encodedHeader, encodedPayload, encodedSig] = parts

    const paddedSignature = (encodedSig || '') + '='.repeat((4 - ((encodedSig || '').length % 4)) % 4)
    const signatureBytes = base64url.decode(paddedSignature)
    const dataToVerify = `${encodedHeader}.${encodedPayload}`
    const dataBuffer = Buffer.from(dataToVerify, 'utf8')

    const isValidSignature = await verifier.verify(Buffer.from(signatureBytes), dataBuffer)
    if (!isValidSignature) {
      void payload
      return { ok: false, result: { valid: false, error: 'Invalid JWT signature' } }
    }
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error)
    return {
      ok: false,
      result: { valid: false, error: `Signature verification failed: ${errorMessage}` }
    }
  }

  return { ok: true }
}

/**
 * Generic JWT utilities for creating and verifying JWT tokens
 * Works with any signing/verification mechanism via interfaces
 *
 * @convention PATTERN-UTILITY, ERROR-THROW-PATTERN
 */
export class JWTUtils {
  /** Seconds before JWT `exp` when clients should refresh long-lived tokens early. */
  static readonly defaultJWTRefreshLeadSeconds = 1800

  /** JWT `exp` as unix seconds when the payload is readable. */
  static jwtExpirationUnix(jwt: string): number | null {
    const parts = jwt.split('.')
    if (parts.length !== 3) {
      return null
    }
    const encodedPayload = parts[1]
    if (!encodedPayload) {
      return null
    }
    const decoded = parseJwtDecodeJsonPart(encodedPayload, 'payload')
    if (!decoded.ok) {
      return null
    }
    const exp = decoded.data.exp
    if (typeof exp !== 'number' || !Number.isFinite(exp)) {
      return null
    }
    return exp
  }

  /**
   * True when the JWT is past `exp` (optional leeway for clock skew).
   * Unreadable / missing `exp` is treated as expired (fail closed) — this helper is
   * not authentication; always {@link verifyJWT} for trust decisions.
   */
  static isJWTExpired(jwt: string, leewaySeconds = 0): boolean {
    const exp = JWTUtils.jwtExpirationUnix(jwt)
    if (exp == null) {
      return true
    }
    return Date.now() / 1000 + leewaySeconds >= exp
  }

  /**
   * True when the JWT is expired or within `refreshLeadSeconds` of expiry.
   * Unreadable / missing `exp` is treated as expired (fail closed).
   */
  static isJWTExpiredOrNearExpiry(
    jwt: string,
    refreshLeadSeconds = JWTUtils.defaultJWTRefreshLeadSeconds
  ): boolean {
    const exp = JWTUtils.jwtExpirationUnix(jwt)
    if (exp == null) {
      return true
    }
    return Date.now() / 1000 + refreshLeadSeconds >= exp
  }

  /**
   * Create JWT token using ES256K algorithm
   */
  static async createJWT(options: JWTOptions, signer: JWTSigner): Promise<string> {
    try {
      const issuer = signer.getIssuer()

      // Validate required options
      if (!issuer) {
        throw createError('JWT_NOISSUER', 'Issuer is undefined')
      }

      if (!options.expiresIn) {
        throw createError('JWT_NOEXP', 'expiresIn is required')
      }

      if (options.subject !== issuer) {
        throw createError('JWT_SUBJECT_ISS_MISMATCH', 'JWT subject must equal signer issuer DID')
      }

      // Prepare payload with expiration handling
      const payload = this.buildJWTPayload(options, issuer)

      // Create JWT using our simple implementation
      const result = await this.createSimpleJWT(payload, signer)
      return result
    } catch (error) {
      throw error
    }
  }

  /**
   * Create JWT using simple implementation with secp256k1
   */
  private static async createSimpleJWT(payload: Record<string, unknown>, signer: JWTSigner): Promise<string> {
    try {
      // Create header with kid (Key ID) for RFC 7515 compliance
      const issuer = signer.getIssuer()
      const header = {
        alg: 'ES256K',
        typ: 'JWT',
        kid: `${issuer}${_DID_JWT_KEY_FRAGMENT}`
      }

      // Encode header and payload
      const encodedHeader = base64url.encode(new TextEncoder().encode(JSON.stringify(header)))
      const encodedPayload = base64url.encode(new TextEncoder().encode(JSON.stringify(payload)))

      // Create the data to sign
      const dataToSign = `${encodedHeader}.${encodedPayload}`

      // Sign the data
      const signature = await this.signData(dataToSign, signer)
      // Signature is a hex string, convert to bytes
      const signatureBytes = Uint8Array.from(Buffer.from(signature, 'hex'))
      const encodedSignature = base64url.encode(signatureBytes)

      // Combine to form JWT
      const jwt = `${dataToSign}.${encodedSignature}`

      return jwt
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)
      throw createError('JWT_FAILED', `JWT creation failed: ${errorMessage}`)
    }
  }

  /**
   * Sign data using the provided signer
   */
  private static async signData(data: string, signer: JWTSigner): Promise<string> {
    try {
      const dataBuffer = Buffer.from(data, 'utf8')
      const signature = signer.sign
        ? await signer.sign(dataBuffer)
        : await signer.signMessageForJwtWireFormat(dataBuffer)
      return signature
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)
      throw createError('JWT_SIGNFAILED', `Failed to sign JWT: ${errorMessage}`)
    }
  }

  /**
   * Parse JWT without signature verification.
   * Validates structure, `typ` (when present), `alg`, issuer, `kid` consistency,
   * and required claims **`sub`**, **`aud`**, numeric **`exp`**, and optional **`iat`**.
   * Does **not** verify the signature — use {@link verifyJWT} with a {@link JWTVerifier} for that.
   */
  static parseJWT(jwt: string, _emitEvent = true): JWTVerificationResult {
    try {
      const parts = jwt.split('.')
      if (parts.length !== 3) {
        return parseJwtInvalid('Invalid JWT format: must have 3 parts')
      }

      const [encodedHeader, encodedPayload, encodedSignature] = parts
      if (!encodedHeader || !encodedPayload || !encodedSignature) {
        return parseJwtInvalid('Invalid JWT format: missing header, payload, or signature')
      }

      const headerDecoded = parseJwtDecodeJsonPart(encodedHeader, 'header')
      if (!headerDecoded.ok) {
        return parseJwtInvalid(headerDecoded.error)
      }
      const header = headerDecoded.data

      const badAlgTyp = validateJwtHeaderShape(header)
      if (badAlgTyp) return badAlgTyp

      const payloadDecoded = parseJwtDecodeJsonPart(encodedPayload, 'payload')
      if (!payloadDecoded.ok) {
        return parseJwtInvalid(payloadDecoded.error)
      }
      const payload = payloadDecoded.data

      const payloadIssuer = validateJwtPayloadAndIssuer(payload)
      if (!payloadIssuer.ok) {
        return payloadIssuer.err
      }
      const { issuer } = payloadIssuer

      const badKid = validateJwtKidHeader(header, issuer)
      if (badKid) return badKid

      const badTime = validateJwtExpiryAndIat(payload)
      if (badTime) return badTime

      return {
        valid: true,
        payload,
        issuer,
        header,
        ...(encodedSignature && { signature: encodedSignature })
      }
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)
      return parseJwtInvalid(`JWT parsing error: ${errorMessage}`)
    }
  }

  /**
   * Verify JWT token with cryptographic validation.
   *
   * **Requires `verifier`:** without it, returns `{ valid: false }`.
   * Pass `options.audience` / `options.subject` to bind the verified token to an expected
   * audience or subject (cross-service replay protection).
   * For structure-only checks (no signature), use {@link JWTUtils.parseJWT}.
   *
   * @param jwt - The JWT token to verify
   * @param verifier - Signature verifier (required for `valid: true`)
   * @param options - Optional audience / subject binding after a valid signature
   * @returns Verification result with payload and metadata
   */
  static async verifyJWT(
    jwt: string,
    verifier?: JWTVerifier,
    options?: JWTVerifyOptions
  ): Promise<JWTVerificationResult> {
    if (verifier) {
      const cacheKey = jwtVerifyCacheKey(jwt, options)
      const cached = getCachedVerification(cacheKey)
      if (cached) return cached
      const inflight = _inflightVerify.get(cacheKey)
      if (inflight) return inflight

      const run = this.runVerifyJWT(jwt, verifier, options)
      _inflightVerify.set(cacheKey, run)
      try {
        return await run
      } finally {
        _inflightVerify.delete(cacheKey)
      }
    }

    return this.runVerifyJWT(jwt, verifier, options)
  }

  private static async runVerifyJWT(
    jwt: string,
    verifier?: JWTVerifier,
    options?: JWTVerifyOptions
  ): Promise<JWTVerificationResult> {
    try {
      // Parse JWT first (without emitting parse event, since we'll emit verify event)
      const parseResult = this.parseJWT(jwt, false)

      if (!parseResult.valid) {
        return parseResult
      }

      const { payload, issuer, header, signature: encodedSignature } = parseResult

      // Verify signature if verifier provided
      if (verifier) {
        const sigCheck = await verifyJwtSignatureBytes(jwt, verifier, payload)
        if (!sigCheck.ok) {
          return sigCheck.result
        }

        const binding = validateJwtVerifyBindings(payload, options)
        if (binding) {
          return binding
        }

        const successResult: JWTVerificationResult = {
          valid: true,
          ...(payload && { payload }),
          ...(issuer && { issuer }),
          ...(header && { header }),
          ...(encodedSignature && { signature: encodedSignature })
        }
        setCachedVerification(jwtVerifyCacheKey(jwt, options), successResult)
        return successResult
      }

      const noVerifierMsg =
        'JWT signature verification requires a verifier; use parseJWT for structure-only inspection'
      void jwtClaimsToSignatureVerifiedFields(payload)
      return { valid: false, error: noVerifierMsg }
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)


      return { valid: false, error: `JWT verification error: ${errorMessage}` }
    }
  }

  /**
   * Build JWT payload with proper expiration handling
   */
  private static buildJWTPayload(options: JWTOptions, issuer: string): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000)
    if (!options.expiresIn) {
      throw createError('JWT_NOEXP', 'expiresIn is required')
    }
    const exp = now + parseExpiresInStrict(options.expiresIn)

    const claims = { ...(options.claims ?? {}) }
    // Callers must not override security-critical standard claims via `claims`.
    delete claims.iss
    delete claims.sub
    delete claims.aud
    delete claims.iat
    delete claims.exp
    delete claims.jti

    const jti =
      typeof options.claims?.jti === 'string' && options.claims.jti.length > 0
        ? options.claims.jti
        : crypto.randomUUID()

    return {
      ...claims,
      iss: issuer,
      sub: options.subject,
      aud: options.audience,
      iat: now,
      exp,
      jti
    }
  }

  // ============================================================================
  // GENERIC CHALLENGE UTILITIES
  // ============================================================================

  /**
   * Generate a generic challenge message for authentication
   *
   * Creates a standardized challenge message that can be signed for authentication.
   * The message includes context to prevent replay attacks.
   *
   * @param context - Context for the challenge (e.g., host URL, user DID, nonce)
   * @returns Challenge message as formatted string
   *
   * @example
   * ```typescript
   * const challenge = JWTUtils.generateChallengeMessage({
   *   purpose: 'Authentication Challenge',
   *   hostUrl: 'https://host.example.com',
   *   userDid: 'did:user:user123...',
   *   nonce: '1234567890-abc123'
   * })
   * ```
   */
  static generateChallengeMessage(context: {
    /** Purpose or title of the challenge (default: 'Authentication Challenge') */
    purpose?: string
    /** Optional host/service URL */
    hostUrl?: string
    /** Optional user DID */
    userDid?: string
    /** Required nonce for replay attack prevention */
    nonce: string
    /** Optional additional context fields */
    additionalFields?: Record<string, string>
  }): string {
    // Leading line is the binary domain separator (not user-visible English),
    // immediately followed by the human-readable purpose line. This binds every
    // signed challenge to the "TR_CHALLENGE_V1" domain so a signature from
    // this path cannot be replayed as a ledger entry, sync envelope, JWT, or
    // access proof, even if those ever adopt similar English prefixes.
    const purpose = context.purpose ?? 'Authentication Challenge'
    assertChallengeFieldSafe('purpose', purpose)
    assertChallengeFieldSafe('nonce', context.nonce)

    const parts = [CHALLENGE_SIGNING_PREFIX, purpose]

    if (context.hostUrl) {
      assertChallengeFieldSafe('hostUrl', context.hostUrl)
      parts.push(`Host: ${context.hostUrl}`)
    }

    if (context.userDid) {
      assertChallengeFieldSafe('userDid', context.userDid)
      parts.push(`User: ${context.userDid}`)
    }

    // Add any additional fields
    if (context.additionalFields) {
      for (const [key, value] of Object.entries(context.additionalFields)) {
        assertChallengeFieldSafe(`additionalFields key (${key})`, key)
        assertChallengeFieldSafe(`additionalFields[${key}]`, value)
        parts.push(`${key}: ${value}`)
      }
    }

    parts.push(`Nonce: ${context.nonce}`)

    return parts.join('\n')
  }

  /**
   * Generate a unique challenge nonce
   *
   * Creates a cryptographically secure nonce for challenge/response authentication.
   * Format: timestamp-randomString for uniqueness and debugging.
   *
   * @returns Nonce string (timestamp-randomString)
   *
   * @example
   * ```typescript
   * const nonce = JWTUtils.generateChallengeNonce()
   * // Returns: "1234567890123-abc123def"
   * ```
   */
  static generateChallengeNonce(): string {
    const rb = randomBytes(10)
    return `${Date.now()}-${bytesToHex(rb)}`
  }
}
