import {
  allocBytes,
  concatBytes,
  decodeBase64ToBytes,
  encodeBytesToBase64,
  bytesToHexString,
  toBytes,
  utf8Decode,
  utf8Encode
} from '../platform/bytes.js'
import type { BytesLike, SeedInput } from '../types/bytes.js'
import { hkdf as nobleHkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import type { AliasEntityKind } from '../types/alias.js'
import {
  type SigningKeyHkdfOptions,
  resolveSigningKeyHkdfInfo,
  ENTITY_SIGNING_KEY_HKDF_SALT_V1
} from '../types/signing-key.js'
import { getEntitySigningRegistry } from '../methods/entity-signing/registry.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { createError } from '../error.js'
// import type { JWK } from './jwk-utils.js'

/** Encryption scheme id: ECDH (secp256k1) + AES-256-GCM. */
export const ENCRYPTION_SCHEME_ECDH_AESGCM = 0x01

const AES_GCM_NONCE_LENGTH = 12

import { ecdhAesGcmHkdfInfo, ecdhAesGcmHkdfSalt } from './ecdh-wire-domains.js'

/**
 * Derive AES-256-GCM key from noble ECDH shared secret (X coordinate via HKDF).
 * Binds `ephemeralPublicKey` into HKDF info so wire malleability (e.g. 02↔03) fails closed.
 */
export function deriveEcdhAesGcmKeyFromSharedSecret(
  sharedSecret: Uint8Array,
  ephemeralPublicKey: Uint8Array
): Uint8Array {
  if (ephemeralPublicKey.length !== 33) {
    throw createError('CRYPTO_ENCRYPT', 'ephemeral public key must be 33-byte compressed secp256k1')
  }
  const ikm = sharedSecret.length > 1 ? sharedSecret.subarray(1) : sharedSecret
  const info = concatBytes(ecdhAesGcmHkdfInfo(), ephemeralPublicKey)
  return nobleHkdf(sha256, ikm, ecdhAesGcmHkdfSalt(), info, 32)
}

/**
 * Build ECDH+AES-GCM wire bytes (base64).
 * Prefer production {@link encryptAnonymousForRecipient}; this accepts caller-chosen
 * ephemeral + nonce for golden vectors — import from `@local-hosting/did/testing`.
 */
export async function buildEcdhAesGcmWireBase64(
  message: BytesLike,
  recipientPublicKey: PublicKey,
  ephemeralPrivateKey: Uint8Array,
  nonce: Uint8Array
): Promise<string> {
  if (nonce.length !== AES_GCM_NONCE_LENGTH) {
    throw createError('CRYPTO_ENCRYPT', `nonce must be ${AES_GCM_NONCE_LENGTH} bytes`)
  }
  const messageBytes = toBytes(message)
  const recipientPublicKeyBytes = recipientPublicKey.toBuffer()
  const sharedSecret = secp256k1.getSharedSecret(ephemeralPrivateKey, recipientPublicKeyBytes)
  const ephemeralPublicKey = secp256k1.getPublicKey(ephemeralPrivateKey, true)
  if (ephemeralPublicKey.length !== 33) {
    throw createError('CRYPTO_ENCRYPT', 'expected compressed ephemeral public key')
  }
  const encryptionKey = deriveEcdhAesGcmKeyFromSharedSecret(sharedSecret, ephemeralPublicKey)

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    encryptionKey as BufferSource,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  )
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: nonce as BufferSource,
      additionalData: ephemeralPublicKey as BufferSource,
      tagLength: 128
    },
    cryptoKey,
    messageBytes as BufferSource
  )

  const combined = allocBytes(1 + ephemeralPublicKey.length + nonce.length + ciphertext.byteLength)
  combined[0] = ENCRYPTION_SCHEME_ECDH_AESGCM
  combined.set(ephemeralPublicKey, 1)
  combined.set(nonce, 1 + ephemeralPublicKey.length)
  combined.set(new Uint8Array(ciphertext), 1 + ephemeralPublicKey.length + nonce.length)
  return encodeBytesToBase64(combined)
}

/**
 * Anonymous ECDH seal for one recipient (fresh ephemeral + AES-GCM).
 * Does not authenticate a sender — only the recipient private key can open the wire.
 */
export async function encryptAnonymousForRecipient(
  message: string | BytesLike,
  recipientPublicKey: PublicKey
): Promise<string> {
  const messageBuffer = typeof message === 'string' ? utf8Encode(message) : toBytes(message)
  for (let i = 0; i < 16; i++) {
    try {
      const ephemeralPrivateKey = secp256k1.utils.randomSecretKey()
      const nonce = new Uint8Array(AES_GCM_NONCE_LENGTH)
      globalThis.crypto.getRandomValues(nonce)
      return await buildEcdhAesGcmWireBase64(
        messageBuffer,
        recipientPublicKey,
        ephemeralPrivateKey,
        nonce
      )
    } catch {
      /* retry invalid scalar / encrypt failure */
    }
  }
  throw createError('CRYPTO_ENCRYPT', 'Encryption failed: could not allocate ephemeral key')
}

/**
 * PrivateKey class for secp256k1 cryptographic operations
 *
 * @convention ERROR-FAIL-FAST, EVENT-EMISSION
 */
export class PrivateKey {
  private key: Uint8Array

  constructor(key: BytesLike) {
    const normalized = toBytes(key)
    this.key = normalized
  }

  toBuffer(): Uint8Array {
    return this.key
  }

  toHex(): string {
    return bytesToHexString(this.key)
  }

  /** Redacted — use {@link toHex} when the secret must be exported deliberately. */
  toString(): string {
    return '[PrivateKey]'
  }

  /** Redacted — use {@link toHex} when the secret must be exported deliberately. */
  toJSON(): string {
    return '[PrivateKey]'
  }

  /** Node.js `util.inspect` / `console.log` — never dump key material. */
  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return '[PrivateKey]'
  }

  /**
   * Derive public key from this private key (secp256k1).
   * @param options - Optional context for logging (e.g. { for: 'identity-from-seed' })
   */
  async toPublicKey(options?: { for?: string }): Promise<PublicKey> {
    // Validate private key before proceeding - fail fast if invalid
    if (this.key.length !== 32) {
      throw createError('CRYPTO_KEYLEN', 'Invalid private key: must be exactly 32 bytes')
    }

    // Check if key is all zeros (invalid)
    if (this.key.every(byte => byte === 0)) {
      throw createError('CRYPTO_BADKEY', 'Invalid private key: cannot be all zeros')
    }

    const isIdentityFlow = Boolean(options?.for)

    try {
      // Use noble curves directly for simplicity and reliability

      // Convert our private key to Uint8Array for noble curves
      const privateKeyUint8 = new Uint8Array(this.key)

      // Uncompressed secp256k1 point (65 bytes) — stable `did:*:z…` multibase for shipped identities.
      // Verification and ECDH ephemerals use compressed keys elsewhere; do not switch this to compressed
      // without an IdentitySuccession migration (alias/slug/storage paths derive from the DID bytes).
      const publicKeyPoint = secp256k1.getPublicKey(privateKeyUint8, false)

      // Store the full uncompressed public key
      const publicKeyBytes = new Uint8Array(publicKeyPoint)
      void isIdentityFlow
      void publicKeyBytes
      return new PublicKey(publicKeyBytes)
    } catch (error) {
      throw error
    }
  }

  async signMessage(message: BytesLike): Promise<string> {
    // Validate private key before proceeding - fail fast if invalid
    if (this.key.length !== 32) {
      throw createError('CRYPTO_KEYLEN', 'Invalid private key: must be exactly 32 bytes')
    }

    // Check if key is all zeros (invalid)
    if (this.key.every(byte => byte === 0)) {
      throw createError('CRYPTO_BADKEY', 'Invalid private key: cannot be all zeros')
    }

    try {
      // `prehash: true` — noble defaults to `prehash: false`, which treats `message` as a
      // pre-computed 32-byte digest and silently truncates anything longer. Opting in makes
      // noble SHA-256 the full message so arbitrary-length inputs are bound into the signature.
      // `lowS: true` — ECDSA signatures have two canonical forms `(r, s)` and `(r, n-s)`, both
      // valid. Without `lowS`, an attacker can derive a "different" signature from any valid one
      // and pass verification — breaking any downstream logic that treats signature bytes as a
      // unique commitment (e.g. ledger row hashes that include `sig`, sig-keyed dedup caches).
      // noble's secp256k1 enables `lowS: true` at the curve level, but we pass it explicitly so
      // this call site survives any future refactor that creates a bare ECDSA without the flag.
      // `verifyMessage` must pass the same options to stay symmetric.
      const privateKeyUint8 = new Uint8Array(this.key)
      const messageUint8 = toBytes(message)
      const signature = secp256k1.sign(messageUint8, privateKeyUint8, { prehash: true, lowS: true })

      // Return the signature as a hex string
      return bytesToHexString(signature)
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)

      throw createError('CRYPTO_SIGNFAIL', `Message signing failed: ${errorMessage}`)
    }
  }

  /**
   * Sign the JWT signing input (`base64url(header).base64url(payload)` UTF-8 bytes) using ES256K
   * with SHA-256 prehash (`prehash: true`, `lowS: true`), matching RFC 7518 ES256K expectations.
   */
  async signMessageForJwtWireFormat(message: BytesLike): Promise<string> {
    if (this.key.length !== 32) {
      throw createError('CRYPTO_KEYLEN', 'Invalid private key: must be exactly 32 bytes')
    }
    if (this.key.every(byte => byte === 0)) {
      throw createError('CRYPTO_BADKEY', 'Invalid private key: cannot be all zeros')
    }

    try {
      const privateKeyUint8 = new Uint8Array(this.key)
      const messageUint8 = toBytes(message)
      const signature = secp256k1.sign(messageUint8, privateKeyUint8, { prehash: true, lowS: true })
      return bytesToHexString(signature)
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)
      throw createError('CRYPTO_SIGNFAIL', `JWT wire-format signing failed: ${errorMessage}`)
    }
  }

  /**
   * Encrypt a message for a specific recipient (anonymous ECDH secp256k1 + AES-256-GCM).
   * Uses a fresh ephemeral key — this instance's secret is **not** bound into the ciphertext
   * (no sender authentication). Wire: [0x01][ephemeral 33][nonce 12][AES-GCM ciphertext+tag].
   * Prefer {@link PrivateKey.encryptForRecipient} for naming clarity at call sites.
   */
  async encrypt(message: string | BytesLike, recipientPublicKey: PublicKey): Promise<string> {
    return encryptAnonymousForRecipient(message, recipientPublicKey)
  }

  /**
   * Check if a string is a valid hex string
   * @param str - String to check
   * @returns True if string is valid hex
   */
  private isHexString(str: string): boolean {
    return /^[0-9a-fA-F]+$/.test(str) && str.length % 2 === 0
  }

  /**
   * Decrypt a UTF-8 text message. Throws when the plaintext is not valid UTF-8 —
   * use {@link PrivateKey.decryptToBytes} for binary payloads.
   */
  async decrypt(encryptedMessage: string): Promise<string> {
    const plaintext = await this.decryptToBytes(encryptedMessage)
    try {
      return utf8Decode(plaintext)
    } catch {
      throw createError(
        'CRYPTO_DECRYPT',
        'Decryption failed: plaintext is not valid UTF-8; use decryptToBytes for binary payloads'
      )
    }
  }

  /**
   * Decrypt a message to raw bytes. Wire format: [scheme_id][payload].
   * 0x01 = ECDH+AES-GCM ([ephemeral 33][nonce 12][ciphertext]).
   */
  async decryptToBytes(encryptedMessage: string): Promise<Uint8Array> {
    try {
      if (!encryptedMessage || encryptedMessage.length === 0) {
        throw createError('CRYPTO_EMPTY', 'Empty encrypted message')
      }

      let combined: Uint8Array
      if (this.isHexString(encryptedMessage)) {
        combined = toBytes(encryptedMessage, 'hex')
      } else {
        try {
          combined = decodeBase64ToBytes(encryptedMessage)
        } catch {
          throw createError('CRYPTO_BASE64', 'Invalid base64 format')
        }
      }

      if (combined.length < 1) {
        throw createError('CRYPTO_TOOSHORT', 'Invalid encrypted data: too short')
      }

      const schemeId = combined[0]

      if (schemeId === ENCRYPTION_SCHEME_ECDH_AESGCM) {
        if (combined.length < 1 + 33 + AES_GCM_NONCE_LENGTH + 16) {
          throw createError('CRYPTO_TOOSHORT', 'Invalid ECDH+AES-GCM payload: too short')
        }
        const ephemeralPublicKey = Uint8Array.from(combined.subarray(1, 34))
        if (ephemeralPublicKey[0] !== 0x02 && ephemeralPublicKey[0] !== 0x03) {
          throw createError('CRYPTO_DECRYPT', 'Invalid ECDH ephemeral public key prefix')
        }
        const nonce = combined.subarray(34, 34 + AES_GCM_NONCE_LENGTH)
        const ciphertext = combined.subarray(34 + AES_GCM_NONCE_LENGTH)
        const ciphertextBytes = Uint8Array.from(ciphertext)

        const privateKeyUint8 = new Uint8Array(this.key)
        const sharedSecret = secp256k1.getSharedSecret(privateKeyUint8, ephemeralPublicKey)
        const decryptionKey = deriveEcdhAesGcmKeyFromSharedSecret(sharedSecret, ephemeralPublicKey)

        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'raw',
          decryptionKey as BufferSource,
          { name: 'AES-GCM', length: 256 },
          false,
          ['decrypt']
        )
        const plaintext = await globalThis.crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: nonce as BufferSource,
            additionalData: ephemeralPublicKey as BufferSource,
            tagLength: 128
          },
          cryptoKey,
          ciphertextBytes
        )

        return new Uint8Array(plaintext)
      }

      throw createError(
        'CRYPTO_UNKNOWN_SCHEME',
        `Unknown encryption scheme: 0x${(schemeId ?? 0).toString(16)}`
      )
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error)
      throw createError('CRYPTO_DECRYPT', `Decryption failed: ${errorMessage}`)
    }
  }

  /**
   * Same as {@link PrivateKey.encrypt} — message to one recipient public key (ECDH + AES-GCM).
   */
  async encryptForRecipient(message: string | BytesLike, recipientPublicKey: PublicKey): Promise<string> {
    return this.encrypt(message, recipientPublicKey)
  }

  /**
   * Same as {@link PrivateKey.decrypt} — ciphertext produced by {@link PrivateKey.encryptForRecipient}.
   */
  async decryptFromSender(encryptedMessage: string): Promise<string> {
    return this.decrypt(encryptedMessage)
  }
}

/**
 * Normalize seed material to `Uint8Array`.
 *
 * @convention ERROR-FAIL-FAST
 */
export function normalizeSeed(seed: SeedInput): Uint8Array {
  if (typeof seed === 'string') {
    return toBytes(seed, 'hex')
  }
  return toBytes(seed)
}

/**
 * Derive a secp256k1 signing private key from a BIP39 seed (or same-length material) and
 * entity kind. Same seed + different `entityKind` yields different keys (and DIDs).
 *
 * @param seed - Typically 64-byte BIP39 `mnemonicToSeed` output
 * @param entityKind - Registered entity signing method name for HKDF domain separation
 */
export function deriveSigningPrivateKeyFromSeed(
  seed: Uint8Array,
  entityKind: AliasEntityKind,
  hkdfOptions?: SigningKeyHkdfOptions
): Uint8Array {
  if (seed.length < 32) {
    throw createError(
      'CRYPTO_SEED_TOOSHORT',
      'Identity signing key requires a seed of at least 32 bytes (BIP39 mnemonic seed is 64 bytes).'
    )
  }
  const ikm = new Uint8Array(seed)
  const registry = getEntitySigningRegistry()
  const { salt, info } = resolveSigningKeyHkdfInfo(entityKind, registry, hkdfOptions)
  const saltBytes = new TextEncoder().encode(salt)
  let infoBytes = new TextEncoder().encode(info)
  for (let attempt = 0; attempt < 8; attempt++) {
    const derived = nobleHkdf(sha256, ikm, saltBytes, infoBytes, 32)
    if (secp256k1.utils.isValidSecretKey(derived)) {
      return new Uint8Array(derived)
    }
    infoBytes = new Uint8Array(sha256(new Uint8Array([...infoBytes, attempt])))
  }
  throw createError(
    'CRYPTO_BADKEY',
    `Could not derive valid secp256k1 signing key for entity kind ${entityKind}`
  )
}

/**
 * Generate private and public keys from a seed buffer using per-entity HKDF (v1).
 *
 * @param seed - Seed buffer (typically 64 bytes from BIP39)
 * @param options - `entityKind` selects the signing-key domain; `for` is for keygen logging
 * @returns Object containing private and public keys
 *
 * @convention PATTERN-FACTORY, ERROR-FAIL-FAST
 */
export async function generateKeysFromSeed(
  seed: Uint8Array,
  options: { entityKind: AliasEntityKind; for?: string }
): Promise<{ privateKey: PrivateKey; publicKey: PublicKey }> {
  const privateKeyBuffer = deriveSigningPrivateKeyFromSeed(seed, options.entityKind)
  const privateKey = new PrivateKey(privateKeyBuffer)
  const publicKey = await privateKey.toPublicKey(options.for === undefined ? undefined : { for: options.for })

  return { privateKey, publicKey }
}

/**
 * PublicKey class for secp256k1 cryptographic operations
 *
 * @convention ERROR-FAIL-FAST, EVENT-EMISSION
 */
export class PublicKey {
  private key: Uint8Array

  constructor(key: BytesLike) {
    const normalized = toBytes(key)
    this.validatePublicKey(normalized)
    this.key = normalized
  }

  private validatePublicKey(key: Uint8Array): void {
    // Check basic format requirements
    if (key.length === 0) {
      throw createError('CRYPTO_NOKEY', 'Invalid public key: cannot be empty')
    }

    // Check for all-zero keys first (before format validation)
    if (key.every(byte => byte === 0)) {
      throw createError('CRYPTO_ALLZERO', 'Invalid public key: cannot be all zeros')
    }

    // For uncompressed format, should be 65 bytes (0x04 + 32 bytes x + 32 bytes y)
    if (key.length === 65 && key[0] === 0x04) {
      // Valid uncompressed format - validate it's on curve
      this.validatePointOnCurve(key)
      return
    }

    // For compressed format, should be 33 bytes (0x02/0x03 + 32 bytes x)
    if (key.length === 33 && (key[0] === 0x02 || key[0] === 0x03)) {
      // Valid compressed format - validate it's on curve
      this.validatePointOnCurve(key)
      return
    }

    // For raw format (64 bytes, just x and y coordinates)
    if (key.length === 64) {
      // Valid raw format - add 0x04 prefix and validate
      const uncompressed = concatBytes(new Uint8Array([0x04]), key)
      this.validatePointOnCurve(uncompressed)
      return
    }

    throw createError(
      'CRYPTO_PUBLEN',
      `Invalid public key format: expected 33, 64, or 65 bytes, got ${key.length}`
    )
  }

  private validatePointOnCurve(key: Uint8Array): void {
    if (!secp256k1.utils.isValidPublicKey(new Uint8Array(key))) {
      throw createError('CRYPTO_COORDS', 'Invalid public key: not on secp256k1 curve')
    }
  }

  toBuffer(): Uint8Array {
    return this.key
  }

  toHex(): string {
    return bytesToHexString(this.key)
  }

  /**
   * Get string representation of public key
   *
   * @param truncate - If true, returns compact format for logging
   *
   * Examples:
   * - toString() → full hex string
   * - toString(true) → "04f6..70c27" (truncated)
   */
  toString(truncate = false): string {
    const hex = this.toHex()
    if (!truncate || hex.length < 20) {
      return hex
    }
    return `${hex.substring(0, 4)}..${hex.substring(hex.length - 5)}`
  }

  toJSON(): string {
    return this.toHex()
  }

  /**
   * Static utility to truncate any public key hex string
   * Useful for truncating public keys found in log message strings
   */
  static truncate(hex: string): string {
    if (hex.length < 20) {
      return hex
    }
    return `${hex.substring(0, 4)}..${hex.substring(hex.length - 5)}`
  }

  async verifyMessage(signature: BytesLike | string, message: BytesLike): Promise<boolean> {
    try {
      let signatureUint8: Uint8Array
      if (typeof signature === 'string') {
        // Compact raw secp256k1 signatures are exactly 64 bytes = 128 hex chars. Reject
        // anything else up front: DER-encoded sigs (~70-72 bytes), recovery-enhanced sigs
        // (65 bytes), truncated/padded hex, or non-hex garbage. Noble's `verify` would reject
        // these too, but failing fast here gives a specific error and prevents any accidental
        // dual-encoding acceptance.
        if (!/^[0-9a-fA-F]{128}$/.test(signature)) {
          return false
        }
        signatureUint8 = toBytes(signature, 'hex')
      } else {
        if (signature.length !== 64) {
          return false
        }
        signatureUint8 = toBytes(signature)
      }

      // ES256K with SHA-256 prehash (`signMessage` / JWT wire format).
      const messageUint8 = toBytes(message)
      const publicKeyUint8 = new Uint8Array(this.key)

      try {
        if (secp256k1.verify(signatureUint8, messageUint8, publicKeyUint8, { prehash: true, lowS: true })) {
          return true
        }
      } catch (inner) {
        const msg = inner instanceof Error ? inner.message : String(inner)
        if (msg.includes('bad point') || msg.includes('not on curve')) {
          throw createError(
            'CRYPTO_BADCURVE',
            `Invalid public key: The key is corrupted or not a valid point on the secp256k1 curve. ${msg}`
          )
        }
        if (msg.includes('signature')) {
          throw createError('CRYPTO_SIGPARSE', `Invalid signature format: ${msg}`)
        }
      }
      return false
    } catch (error) {
      // Check for specific curve-related errors and provide better error messages
      const errorMessage = error instanceof Error ? error.message : String(error)

      if (errorMessage.includes('bad point') || errorMessage.includes('not on curve')) {
        throw createError(
          'CRYPTO_BADCURVE',
          `Invalid public key: The key is corrupted or not a valid point on the secp256k1 curve. ${errorMessage}`
        )
      }

      if (errorMessage.includes('signature')) {
        throw createError('CRYPTO_SIGPARSE', `Invalid signature format: ${errorMessage}`)
      }

      // For other errors, just return false (signature verification failed)
      return false
    }
  }
}
