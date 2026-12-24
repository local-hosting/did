import { describe, expect, it } from 'vitest'
import {
  englishMnemonicToEntropy,
  entropyToEnglishMnemonic,
  generateEnglishMnemonic,
  mnemonicToSeed,
  validateEnglishMnemonic
} from '../../src/crypto/bip39.js'

const ABANDON_12 =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

describe('English BIP39', () => {
  it('round-trips entropy through a 12-word phrase', () => {
    const entropy = englishMnemonicToEntropy(ABANDON_12)
    expect(entropy.byteLength).toBe(16)
    expect(entropyToEnglishMnemonic(entropy)).toBe(ABANDON_12)
    expect(validateEnglishMnemonic(ABANDON_12)).toBe(true)
  })

  it('derives a stable 64-byte seed', () => {
    const a = mnemonicToSeed(ABANDON_12)
    const b = mnemonicToSeed(ABANDON_12)
    expect(a.byteLength).toBe(64)
    expect(a).toEqual(b)
  })

  it('generates a checksum-valid phrase for the requested strength', () => {
    const phrase = generateEnglishMnemonic(256)
    expect(phrase.split(' ')).toHaveLength(24)
    expect(validateEnglishMnemonic(phrase)).toBe(true)
  })

  it('rejects an unsupported strength', () => {
    expect(() => generateEnglishMnemonic(64)).toThrowError(
      expect.objectContaining({ code: 'CRYPTO_BIP39_STRENGTH' })
    )
  })
})
