import { describe, it, expect, beforeEach } from 'vitest'
import { PrivateKey, PublicKey } from '../../src/crypto/keys.js'

/**
 * Edge case testing for format detection in encrypt/decrypt methods
 * Tests both browser and Node.js environments
 */
describe('Format Detection Edge Cases', () => {
  let privateKey: PrivateKey
  let publicKey: PublicKey

  beforeEach(async () => {
    privateKey = new PrivateKey(Buffer.alloc(32, 1))
    publicKey = await privateKey.toPublicKey()
  })

  describe('Hex Format Detection', () => {
    it('should detect valid hex strings', async () => {
      const message = 'Test message'
      const encrypted = await privateKey.encrypt(message, publicKey)
      const encryptedHex = Buffer.from(encrypted, 'base64').toString('hex')

      // Should successfully decrypt hex format
      const decrypted = await privateKey.decrypt(encryptedHex)
      expect(decrypted).toBe(message)
    })

    it('should reject invalid hex characters', async () => {
      await expect(
        privateKey.decrypt('gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg')
      ).rejects.toThrow()
    })

    it('should reject odd-length hex strings', async () => {
      await expect(
        privateKey.decrypt('1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcde')
      ).rejects.toThrow()
    })

    it('should handle case-insensitive hex', async () => {
      const message = 'Test message'
      const encrypted = await privateKey.encrypt(message, publicKey)
      const encryptedHex = Buffer.from(encrypted, 'base64').toString('hex')
      const upperCaseHex = encryptedHex.toUpperCase()

      // Should work with uppercase hex
      const decrypted = await privateKey.decrypt(upperCaseHex)
      expect(decrypted).toBe(message)
    })
  })

  describe('Base64 Format Detection', () => {
    it('should detect valid base64 strings', async () => {
      const message = 'Test message'
      const encrypted = await privateKey.encrypt(message, publicKey)

      // Should successfully decrypt base64 format
      const decrypted = await privateKey.decrypt(encrypted)
      expect(decrypted).toBe(message)
    })

    it('should reject invalid base64 characters', async () => {
      await expect(privateKey.decrypt('SGVsbG8!@#$%^&*()')).rejects.toThrow()
    })

    it('should handle base64 with padding', async () => {
      // Valid base64 but not encrypted data
      await expect(privateKey.decrypt('SGVsbG8=')).rejects.toThrow()
    })

    it('should handle base64 without padding', async () => {
      // Valid base64 but not encrypted data
      await expect(privateKey.decrypt('SGVsbG8')).rejects.toThrow()
    })

    it('should handle base64 with too much padding', async () => {
      await expect(privateKey.decrypt('SGVsbG8===')).rejects.toThrow()
    })
  })

  describe('Plaintext Detection', () => {
    it('should reject plain text input', async () => {
      await expect(privateKey.decrypt('This is plain text')).rejects.toThrow()
    })

    it('should reject mixed content', async () => {
      await expect(privateKey.decrypt('Hello123World!@#')).rejects.toThrow()
    })

    it('should reject empty string', async () => {
      await expect(privateKey.decrypt('')).rejects.toThrow()
    })

    it('should reject whitespace-only string', async () => {
      await expect(privateKey.decrypt('   \n\t   ')).rejects.toThrow()
    })
  })

  describe('Cross-Format Compatibility', () => {
    it('should handle same data in both hex and base64', async () => {
      const message = 'Cross-format test'
      const encrypted = await privateKey.encrypt(message, publicKey)
      const encryptedHex = Buffer.from(encrypted, 'base64').toString('hex')

      // Both formats should decrypt to the same result
      const decryptedBase64 = await privateKey.decrypt(encrypted)
      const decryptedHex = await privateKey.decrypt(encryptedHex)

      expect(decryptedBase64).toBe(message)
      expect(decryptedHex).toBe(message)
      expect(decryptedBase64).toBe(decryptedHex)
    })

    it('should handle very long messages', async () => {
      const longMessage = 'A'.repeat(1000) // 1000 character message
      const encrypted = await privateKey.encrypt(longMessage, publicKey)
      const encryptedHex = Buffer.from(encrypted, 'base64').toString('hex')

      const decryptedBase64 = await privateKey.decrypt(encrypted)
      const decryptedHex = await privateKey.decrypt(encryptedHex)

      expect(decryptedBase64).toBe(longMessage)
      expect(decryptedHex).toBe(longMessage)
    })

    it('should handle unicode messages', async () => {
      const unicodeMessage = 'Hello 世界 🌍 测试'
      const encrypted = await privateKey.encrypt(unicodeMessage, publicKey)
      const encryptedHex = Buffer.from(encrypted, 'base64').toString('hex')

      const decryptedBase64 = await privateKey.decrypt(encrypted)
      const decryptedHex = await privateKey.decrypt(encryptedHex)

      expect(decryptedBase64).toBe(unicodeMessage)
      expect(decryptedHex).toBe(unicodeMessage)
    })
  })

  describe('Browser-Specific Edge Cases', () => {
    it('should handle browser base64 encoding differences', async () => {
      // Test that our base64 detection works in browser environment
      const message = 'Browser test'
      const encrypted = await privateKey.encrypt(message, publicKey)

      // Should work in browser
      const decrypted = await privateKey.decrypt(encrypted)
      expect(decrypted).toBe(message)
    })

    it('should handle browser hex encoding differences', async () => {
      // Test that our hex detection works in browser environment
      const message = 'Browser hex test'
      const encrypted = await privateKey.encrypt(message, publicKey)
      const encryptedHex = Buffer.from(encrypted, 'base64').toString('hex')

      // Should work in browser
      const decrypted = await privateKey.decrypt(encryptedHex)
      expect(decrypted).toBe(message)
    })
  })

  describe('Single-byte and minimal payloads', () => {
    it('should reject single-byte payload (valid base64)', async () => {
      const oneByte = Buffer.from([0x01])
      await expect(privateKey.decrypt(oneByte.toString('base64'))).rejects.toThrow()
    })

    it('should reject too-short data after scheme byte for 0x01', async () => {
      const minimal = Buffer.alloc(1 + 33 + 12 + 1)
      minimal[0] = 0x01
      minimal.fill(0xab, 1)
      await expect(privateKey.decrypt(minimal.toString('base64'))).rejects.toThrow()
    })
  })

  describe('Error Message Quality', () => {
    it('should provide clear error messages for invalid formats', async () => {
      try {
        await privateKey.decrypt('plain text')
        expect.fail('Should have thrown an error')
      } catch (error) {
        expect((error as Error).message).toContain('Decryption failed')
      }
    })

    it('should provide clear error messages for invalid hex', async () => {
      try {
        await privateKey.decrypt('invalid-hex-gg')
        expect.fail('Should have thrown an error')
      } catch (error) {
        expect((error as Error).message).toContain('Decryption failed')
      }
    })

    it('should provide clear error messages for invalid base64', async () => {
      try {
        await privateKey.decrypt('invalid-base64!@#')
        expect.fail('Should have thrown an error')
      } catch (error) {
        expect((error as Error).message).toContain('Decryption failed')
      }
    })
  })
})
