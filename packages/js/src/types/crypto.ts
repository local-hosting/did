export type JWK = {
  kty: string
  crv: string
  x: string
  y?: string
  use?: string
  alg?: string
  kid?: string
}

export type JWKValidationResult = {
  valid: boolean
  publicKeyHex?: string
  error?: string
}

/** AES-256-GCM payload under a shared 32-byte key ({@link encryptWithSharedKey}). */
export type SharedKeyCiphertext = {
  iv: string
  ct: string
  tag: string
}

/**
 * Binary AES-256-GCM payload under a shared 32-byte key ({@link encryptSharedKeyBytes}).
 * `ciphertext` is WebCrypto combined bytes: ciphertext || 16-byte tag.
 */
export type SharedKeyCiphertextBytes = {
  iv: Uint8Array
  ciphertext: Uint8Array
}

/** One Shamir share of a secret byte string. Index is 1–255. */
export type ShamirShare = {
  index: number
  threshold: number
  value: Uint8Array
}