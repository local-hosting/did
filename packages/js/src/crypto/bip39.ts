/**
 * English BIP39 helpers. Callers own typed prefixes, alias wordlists, and HKDF domains.
 */

import { isBytes } from '@noble/hashes/utils.js'
import {
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  mnemonicToSeedSync,
  validateMnemonic
} from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { createError } from '../error.js'

const VALID_STRENGTH_BITS = new Set([128, 160, 192, 224, 256])

function wrapBip39Error(code: string, error: unknown): Error & { code: string } {
  const message = error instanceof Error ? error.message : String(error)
  return createError(code, message)
}

/** Generate a new English BIP39 phrase. `strengthBits` is 128–256 in steps of 32. */
export function generateEnglishMnemonic(strengthBits = 128): string {
  if (!VALID_STRENGTH_BITS.has(strengthBits)) {
    throw createError(
      'CRYPTO_BIP39_STRENGTH',
      `BIP39 strength must be 128, 160, 192, 224, or 256 bits (got ${strengthBits})`
    )
  }
  return generateMnemonic(wordlist, strengthBits)
}

/** True when `phrase` is a checksum-valid English BIP39 mnemonic. */
export function validateEnglishMnemonic(phrase: string): boolean {
  return validateMnemonic(phrase, wordlist)
}

/** Encode entropy bytes as an English BIP39 phrase. */
export function entropyToEnglishMnemonic(entropy: Uint8Array): string {
  if (!isBytes(entropy)) {
    throw createError('CRYPTO_BIP39_ENTROPY', 'BIP39 entropy must be a Uint8Array')
  }
  try {
    return entropyToMnemonic(entropy, wordlist)
  } catch (error) {
    throw wrapBip39Error('CRYPTO_BIP39_ENTROPY', error)
  }
}

/** Decode a checksum-valid English BIP39 phrase to entropy bytes. */
export function englishMnemonicToEntropy(phrase: string): Uint8Array {
  try {
    return mnemonicToEntropy(phrase, wordlist)
  } catch (error) {
    throw wrapBip39Error('CRYPTO_BIP39_MNEMONIC', error)
  }
}

/**
 * BIP39 seed (64 bytes) from an English mnemonic and optional passphrase.
 * Does not apply app HKDF domains — callers derive signing keys separately.
 */
export function mnemonicToSeed(phrase: string, passphrase = ''): Uint8Array {
  try {
    return mnemonicToSeedSync(phrase, passphrase)
  } catch (error) {
    throw wrapBip39Error('CRYPTO_BIP39_SEED', error)
  }
}

/** English BIP39 wordlist (2048 words). */
export function englishBip39Wordlist(): readonly string[] {
  return wordlist
}

/** True when `word` is in the English BIP39 wordlist. */
export function isEnglishBip39Word(word: string): boolean {
  return wordlist.includes(word)
}
