/** Entity-signing DID runtime (parse, format, narrow) — registry-driven method names. */

import type { AliasEntityKind } from '../../types/alias.js'
import type { DIDSigningString, DIDValidationResult } from '../../types/did.js'
import type { DIDEntityString, ParsedEntitySigningDid } from './entity-signing-types.js'
import { parseEntityMethodName, parseEntityMethodNameLoose } from './alias-entity-kind.js'
import {
  getEntitySigningRegistry,
  type EntitySigningRegistry
} from './registry.js'
import { createError } from '../../error.js'
import type { PublicKey } from '../../crypto/keys.js'
import { base58 } from '@scure/base'
import {
  MAX_SIGNING_MULTIBASE_BODY_LEN,
  MIN_SIGNING_MULTIBASE_BODY_LEN
} from '../key/multibase-limits.js'

export { MAX_SIGNING_MULTIBASE_BODY_LEN, MIN_SIGNING_MULTIBASE_BODY_LEN } from '../key/multibase-limits.js'

const DID_PREFIX_RE = /^did:([a-z]+):(.+)$/i
const BASE58_BODY = /^[1-9A-HJ-NP-Za-km-z]+$/

/** True when `z…` is long enough base58btc to be entity signing key material. */
export function isValidSigningMultibaseKey(multibaseKey: string): boolean {
  if (!multibaseKey || typeof multibaseKey !== 'string') {
    return false
  }
  const trimmed = multibaseKey.trim()
  if (!trimmed.startsWith('z') && !trimmed.startsWith('Z')) {
    return false
  }
  const body = trimmed.slice(1)
  if (body.length < MIN_SIGNING_MULTIBASE_BODY_LEN) {
    return false
  }
  if (body.length > MAX_SIGNING_MULTIBASE_BODY_LEN) {
    return false
  }
  if (!BASE58_BODY.test(body)) {
    return false
  }
  try {
    base58.decode(body)
  } catch {
    return false
  }
  return true
}

export function entitySigningDidMethods(
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): readonly string[] {
  return [...registry.methods]
}

export function isEntitySigningDidMethod(
  method: string,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): boolean {
  return registry.methods.has(method.toLowerCase())
}

export function isEntitySigningDid(did: string): did is DIDSigningString {
  return parseEntitySigningDid(did) !== null
}

export function isDIDEntityString(did: string): did is DIDEntityString {
  const parsed = parseEntitySigningDid(did)
  return parsed !== null
}

export function isDidForEntityKind(did: string, kind: string): boolean {
  return entityKindFromDid(did) === kind
}

export function parseEntitySigningDid(
  did: string,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): ParsedEntitySigningDid | null {
  if (!did || typeof did !== 'string') {
    return null
  }
  const match = did.match(DID_PREFIX_RE)
  if (!match) {
    return null
  }
  const methodCapture = match[1]
  const keyCapture = match[2]
  if (methodCapture === undefined || keyCapture === undefined) {
    return null
  }
  const methodRaw = methodCapture.toLowerCase()
  const multibaseKey = keyCapture
  if (!isValidSigningMultibaseKey(multibaseKey)) {
    return null
  }

  if (methodRaw === 'key') {
    return null
  }

  const entityKind = parseEntityMethodName(methodRaw, registry)
  if (!entityKind) {
    return null
  }

  return {
    method: entityKind,
    entityKind,
    multibaseKey
  }
}

/** {@link parseEntitySigningDid} or throw (`Invalid signing DID: …`). */
export function requireSigningDid(raw: string): DIDSigningString {
  const trimmed = raw.trim()
  if (!trimmed || !parseEntitySigningDid(trimmed)) {
    const preview = trimmed.slice(0, 48)
    const ell = trimmed.length > 48 ? '…' : ''
    throw createError('DID_INVALID', `Invalid signing DID: ${preview}${ell}`)
  }
  return trimmed as DIDSigningString
}

/** Entity kind from `did:<kind>:…`; `undefined` for legacy signing DID or non-DID input. */
export function entityKindFromDid(
  did: string,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): AliasEntityKind | undefined {
  const parsed = parseEntitySigningDid(did, registry)
  return parsed ? parsed.entityKind : undefined
}

/** Entity kind from `did:<method>:` without valid multibase key (aliases, log subjects, health labels). */
export function entityKindFromDidLoose(
  did: string,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): AliasEntityKind | undefined {
  const strict = entityKindFromDid(did, registry)
  if (strict) return strict
  const match = did.match(DID_PREFIX_RE)
  if (!match) return undefined
  const rawCapture = match[1]
  if (rawCapture === undefined) {
    return undefined
  }
  return parseEntityMethodNameLoose(rawCapture, registry)
}

/** Multibase key portion (`z…`) after `did:<method>:`. */
export function extractMultibaseKeyString(did: string): string {
  const parsed = parseEntitySigningDid(did)
  if (parsed) {
    return parsed.multibaseKey
  }
  const match = did.match(/^did:[^:]+:(.*)$/s)
  if (match) {
    return match[1] ?? ''
  }
  return did
}

/** Base58 payload without multibase `z` prefix (storage / cache keys). */
export function base58FromSigningDid(did: string): string {
  const key = extractMultibaseKeyString(did)
  return key.replace(/^[zZ]/, '')
}

export function normalizeSigningDidToBase58(
  did: string,
  registry: EntitySigningRegistry = getEntitySigningRegistry()
): string {
  if (!did || typeof did !== 'string') {
    return ''
  }
  const methodMatch = did.match(/^did:([^:]+):/)
  const method = methodMatch?.[1]?.toLowerCase()
  if (method && registry.bareBase58StorageMethods.has(method)) {
    return base58FromSigningDid(did)
  }
  if (parseEntitySigningDid(did, registry)) {
    return base58FromSigningDid(did)
  }
  return did
}

/** True when two signing DIDs refer to the same multibase key across entity methods. */
export function signingDidsShareMultibaseKey(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || b.length === 0) {
    return false
  }
  if (a === b) {
    return true
  }
  const ba = normalizeSigningDidToBase58(a)
  const bb = normalizeSigningDidToBase58(b)
  return ba.length > 0 && ba === bb
}

/**
 * Canonical entity signing URI for `kind`.
 * Lowercases / aliases the method, requires multibase `z`, and rewrites to `did:<kind>:z…`.
 */
export function canonicalEntitySigningDid(did: string, kind: AliasEntityKind): string {
  const trimmed = did.trim()
  if (!trimmed) {
    return did
  }
  const parsed = parseEntitySigningDid(trimmed)
  if (parsed) {
    return formatEntityDidUri(kind, parsed.multibaseKey)
  }
  const multibaseKey = extractMultibaseKeyString(trimmed)
  if (!multibaseKey || multibaseKey === trimmed) {
    return trimmed
  }
  if (!isValidSigningMultibaseKey(multibaseKey)) {
    return trimmed
  }
  return formatEntityDidUri(kind, multibaseKey)
}

/** Build `did:<entityKind>:z<base58btc(multicodec-prefixed secp256k1 pub)>`. */
export function formatEntityDidUri(kind: string, multibaseKeyId: string): DIDSigningString {
  const id = multibaseKeyId.startsWith('z') ? multibaseKeyId : `z${multibaseKeyId}`
  return `did:${kind}:${id}`
}

/** Encode public key to multibase key id (secp256k1 multicodec payload). */
export function multibaseKeyIdFromPublicKey(
  publicKey: PublicKey,
  addMulticodecPrefix: (raw: Uint8Array, codec: number) => Uint8Array
): string {
  const publicKeyBuffer = publicKey.toBuffer()
  const publicKeyUint8 = new Uint8Array(publicKeyBuffer)
  const multicodecKey = addMulticodecPrefix(publicKeyUint8, 0xe7)
  return `z${base58.encode(multicodecKey)}`
}

export function formatSigningDidUri(
  method: string,
  multibaseKeyId: string
): DIDSigningString {
  return formatEntityDidUri(method, multibaseKeyId)
}

export type ValidateSigningDidUriOptions = {
  minLength?: number
  maxLength?: number
}

/**
 * Structural validation for entity-signing / did:key-style URIs (not cryptographic trust).
 */
export function validateSigningDidUri(
  did: string,
  options: ValidateSigningDidUriOptions = {}
): DIDValidationResult {
  const minLength = options.minLength ?? 20
  const maxLength = options.maxLength ?? 500
  try {
    if (!did || typeof did !== 'string') {
      return { valid: false, did: '', error: 'DID must be a non-empty string' }
    }
    // Length before any base58 decode (CPU DoS).
    if (did.length < minLength || did.length > maxLength) {
      return { valid: false, did: '', error: 'Invalid DID length — security validation failed' }
    }
    if (did.startsWith('did:jwk:')) {
      return { valid: true, did }
    }
    if (!isEntitySigningDid(did)) {
      return {
        valid: false,
        did: '',
        error: 'Invalid DID format — expected did:jwk:… or did:<method>:… entity signing URI'
      }
    }
    return { valid: true, did }
  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error)
    return { valid: false, did: '', error: `DID validation failed: ${errorMessage}` }
  }
}
