import { Buffer } from 'buffer'
import { createError } from '../error.js'
import { PrivateKey, PublicKey } from './keys.js'
import { generateSecureRandom } from './random.js'
import { secp256k1 } from '@noble/curves/secp256k1.js'

function freshEphemeralPrivateKey(): PrivateKey {
  for (let i = 0; i < 16; i++) {
    try {
      return new PrivateKey(Buffer.from(generateSecureRandom(32)))
    } catch {
      /* retry invalid scalar */
    }
  }
  throw createError('CRYPTO_BADKEY', 'Could not allocate ephemeral encrypt key')
}

export function coercePrivateKeyInput(privateKey: PrivateKey | string): PrivateKey {
  if (privateKey instanceof PrivateKey) {
    return privateKey
  }
  const hex = privateKey.trim().replace(/^0x/i, '')
  return new PrivateKey(Buffer.from(hex, 'hex'))
}

export async function encryptForRecipient(
  message: string | Buffer,
  recipientPublicKey: PublicKey,
  senderPrivateKey?: PrivateKey
): Promise<string> {
  const sk = senderPrivateKey ?? freshEphemeralPrivateKey()
  return sk.encryptForRecipient(message, recipientPublicKey)
}

export async function decryptFromSender(encryptedMessage: string, privateKey: PrivateKey): Promise<string> {
  return privateKey.decryptFromSender(encryptedMessage)
}