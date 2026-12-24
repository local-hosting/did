import { toBytes } from '../platform/bytes.js'
import { createError } from '../error.js'
import { encryptAnonymousForRecipient, PrivateKey, PublicKey } from './keys.js'
import { extractPublicKeyForAuth } from '../resolve/verify-via-vm.js'
import type { BytesLike } from '../types/bytes.js'

/** Normalize recipient material: `PublicKey`, signing DID, or 33/65-byte public key hex. */
export function publicKeyFromRecipientInput(input: PublicKey | string): PublicKey {
  if (input instanceof PublicKey) {
    return input
  }
  const trimmed = input.trim()
  if (trimmed.startsWith('did:')) {
    return extractPublicKeyForAuth(trimmed)
  }
  const hex = trimmed.replace(/^0x/i, '')
  if (!/^[0-9a-fA-F]+$/.test(hex) || (hex.length !== 66 && hex.length !== 130 && hex.length !== 128)) {
    throw createError('CRYPTO_KEYLEN', 'Recipient must be a signing DID or public key hex')
  }
  return new PublicKey(toBytes(hex, 'hex'))
}

export function coercePrivateKeyInput(privateKey: PrivateKey | string): PrivateKey {
  if (privateKey instanceof PrivateKey) {
    return privateKey
  }
  const hex = privateKey.trim().replace(/^0x/i, '')
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw createError('CRYPTO_KEYLEN', 'Private key hex must be exactly 32 bytes (64 hex chars)')
  }
  return new PrivateKey(toBytes(hex, 'hex'))
}

/**
 * Anonymous ECDH seal for one recipient (fresh ephemeral key + AES-GCM).
 * Does not authenticate a sender — only the recipient private key can open the wire.
 */
export async function encryptForRecipient(
  message: string | BytesLike,
  recipientPublicKey: PublicKey
): Promise<string> {
  return encryptAnonymousForRecipient(message, recipientPublicKey)
}

/** Open a UTF-8 text seal; throws on binary plaintext (use {@link decryptFromSenderToBytes}). */
export async function decryptFromSender(encryptedMessage: string, privateKey: PrivateKey): Promise<string> {
  return privateKey.decryptFromSender(encryptedMessage)
}

/** Open a seal from {@link encryptForRecipient} to raw bytes (any plaintext encoding). */
export async function decryptFromSenderToBytes(
  encryptedMessage: string,
  privateKey: PrivateKey
): Promise<Uint8Array> {
  return privateKey.decryptToBytes(encryptedMessage)
}
