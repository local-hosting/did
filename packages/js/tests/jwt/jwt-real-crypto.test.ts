import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest'
import { Buffer } from 'node:buffer'
import { JWTUtils, clearVerifyCache } from '../../src/jwt/jwt-utils.js'
import {
  jwtVerifierFromPublicKey,
  loadParityJwtIdentity,
  type ParityJwtIdentity
} from '../fixtures/jwt-signing-harness.js'

describe('JWT real crypto (ES256K)', () => {
  let user: ParityJwtIdentity
  let otherUser: ParityJwtIdentity

  beforeAll(async () => {
    user = await loadParityJwtIdentity('alpha')
    otherUser = await loadParityJwtIdentity('beta')
  })

  beforeEach(() => {
    clearVerifyCache()
  })

  describe('create and verify', () => {
    it('creates and verifies JWT with real secp256k1 keys', async () => {
      const options = {
        subject: user.did,
        audience: 'test-audience',
        expiresIn: '1h',
        claims: { role: 'admin', permissions: ['read', 'write'] }
      }

      const jwt = await JWTUtils.createJWT(options, user.signer)

      expect(typeof jwt).toBe('string')
      expect(jwt.split('.').length).toBe(3)

      const result = await JWTUtils.verifyJWT(jwt, user.verifier)

      expect(result.valid).toBe(true)
      expect(result.header?.alg).toBe('ES256K')
      expect(result.payload?.sub).toBe(user.did)
      expect(result.payload?.aud).toBe('test-audience')
      expect(result.payload?.role).toBe('admin')
      expect(result.payload?.permissions).toEqual(['read', 'write'])
    })

    it('fails verification with wrong public key', async () => {
      const jwt = await JWTUtils.createJWT(
        { subject: user.did, audience: 'test-audience', expiresIn: '1h' },
        user.signer
      )

      const result = await JWTUtils.verifyJWT(jwt, otherUser.verifier)

      expect(result.valid).toBe(false)
      expect(result.error).toContain('Invalid JWT signature')
    })

    it('handles expired JWT correctly', async () => {
      vi.useFakeTimers()
      const issued = new Date('2024-06-01T12:00:00.000Z')
      vi.setSystemTime(issued)
      const jwt = await JWTUtils.createJWT(
        { subject: user.did, audience: 'test-audience', expiresIn: '1h' },
        user.signer
      )
      vi.setSystemTime(new Date('2024-06-01T14:00:01.000Z'))
      const result = await JWTUtils.verifyJWT(jwt, user.verifier)
      vi.useRealTimers()

      expect(result.valid).toBe(false)
      expect(result.error).toContain('JWT has expired')
    })

    it('handles malformed JWT correctly', async () => {
      const result = await JWTUtils.verifyJWT('not.a.jwt', user.verifier)

      expect(result.valid).toBe(false)
      expect(result.error).toBeDefined()
    })

    it('handles JWT with invalid signature', async () => {
      const jwt = await JWTUtils.createJWT(
        { subject: user.did, audience: 'test-audience', expiresIn: '1h' },
        user.signer
      )

      const parts = jwt.split('.')
      const corruptedJWT = `${parts[0]}.${parts[1]}.corrupted-signature`

      const result = await JWTUtils.verifyJWT(corruptedJWT, user.verifier)

      expect(result.valid).toBe(false)
      expect(result.error).toBeDefined()
    })
  })

  describe('signature consistency', () => {
    it('produces identical JWT bytes for fixed iat via frozen clock and fixed jti', async () => {
      vi.useFakeTimers()
      vi.setSystemTime(new Date('2025-01-15T12:00:00.000Z'))
      try {
        const options = {
          subject: user.did,
          audience: 'test-audience',
          expiresIn: '1h',
          claims: { jti: 'fixed-jti-for-parity' }
        }

        const jwt1 = await JWTUtils.createJWT(options, user.signer)
        const jwt2 = await JWTUtils.createJWT(options, user.signer)

        expect(jwt1).toBe(jwt2)

        const result1 = await JWTUtils.verifyJWT(jwt1, user.verifier)
        const result2 = await JWTUtils.verifyJWT(jwt2, user.verifier)

        expect(result1.valid).toBe(true)
        expect(result2.valid).toBe(true)
      } finally {
        vi.useRealTimers()
      }
    })

    it('produces different tokens for different audiences', async () => {
      const base = {
        subject: user.did,
        expiresIn: '1h' as const
      }
      const jwt1 = await JWTUtils.createJWT({ ...base, audience: 'audience-a' }, user.signer)
      const jwt2 = await JWTUtils.createJWT({ ...base, audience: 'audience-b' }, user.signer)

      expect(jwt1).not.toBe(jwt2)

      const result1 = await JWTUtils.verifyJWT(jwt1, user.verifier)
      const result2 = await JWTUtils.verifyJWT(jwt2, user.verifier)

      expect(result1.valid).toBe(true)
      expect(result2.valid).toBe(true)
      expect(result1.payload?.aud).toBe('audience-a')
      expect(result2.payload?.aud).toBe('audience-b')
    })
  })

  describe('payload edge cases', () => {
    it('handles large custom claim payloads', async () => {
      const largeClaims = {
        permissions: Array.from({ length: 100 }, (_, i) => `permission-${i}`),
        metadata: {
          description: 'A very long description that contains lots of text to test large payload handling',
          tags: Array.from({ length: 50 }, (_, i) => `tag-${i}`)
        }
      }

      const jwt = await JWTUtils.createJWT(
        {
          subject: user.did,
          audience: 'test-audience',
          expiresIn: '1h',
          claims: largeClaims
        },
        user.signer
      )

      expect(jwt.length).toBeGreaterThan(1000)

      const result = await JWTUtils.verifyJWT(jwt, user.verifier)

      expect(result.valid).toBe(true)
      expect(result.payload?.permissions).toHaveLength(100)
      expect((result.payload as { metadata?: { tags?: unknown[] } })?.metadata?.tags).toHaveLength(50)
    })

    it('handles special characters in claims', async () => {
      const specialClaims = {
        unicode: '🚀 Hello 世界 🌍',
        symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
        quotes: 'He said "Hello" and \'Goodbye\'',
        newlines: 'Line 1\nLine 2\r\nLine 3'
      }

      const jwt = await JWTUtils.createJWT(
        {
          subject: user.did,
          audience: 'test-audience',
          expiresIn: '1h',
          claims: specialClaims
        },
        user.signer
      )

      const result = await JWTUtils.verifyJWT(jwt, user.verifier)

      expect(result.valid).toBe(true)
      expect(result.payload?.unicode).toBe('🚀 Hello 世界 🌍')
      expect(result.payload?.symbols).toBe('!@#$%^&*()_+-=[]{}|;:,.<>?')
      expect(result.payload?.quotes).toBe('He said "Hello" and \'Goodbye\'')
    })
  })

  describe('verify failure modes', () => {
    it('fails when JWT structure is invalid', async () => {
      const result = await JWTUtils.verifyJWT('invalid.jwt', user.verifier)

      expect(result.valid).toBe(false)
      expect(result.error).toContain('must have 3 parts')
    })

    it('fails when signature bytes are wrong for an otherwise valid token', async () => {
      const jwt = await JWTUtils.createJWT(
        { subject: user.did, audience: 'test-app', expiresIn: '1h' },
        user.signer
      )

      const parts = jwt.split('.')
      const tamperedSignature = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
      const tamperedJWT = `${parts[0]}.${parts[1]}.${tamperedSignature}`

      const result = await JWTUtils.verifyJWT(tamperedJWT, user.verifier)

      expect(result.valid).toBe(false)
      expect(result.error).toContain('Invalid JWT signature')
    })

    it('verifier accepts only matching key material', async () => {
      const jwt = await JWTUtils.createJWT(
        { subject: user.did, audience: 'test-app', expiresIn: '1h' },
        user.signer
      )
      const wrongVerifier = jwtVerifierFromPublicKey(otherUser.publicKey)
      // Correct verifier first — cache must not let a later wrong verifier succeed (J-H1).
      expect((await JWTUtils.verifyJWT(jwt, user.verifier)).valid).toBe(true)
      expect((await JWTUtils.verifyJWT(jwt, wrongVerifier)).valid).toBe(false)
    })

    it('does not reuse verification cache across different verifiers (J-H1)', async () => {
      const jwt = await JWTUtils.createJWT(
        { subject: user.did, audience: 'test-app', expiresIn: '1h' },
        user.signer
      )
      const wrongVerifier = jwtVerifierFromPublicKey(otherUser.publicKey)
      expect((await JWTUtils.verifyJWT(jwt, user.verifier)).valid).toBe(true)
      const cross = await JWTUtils.verifyJWT(jwt, wrongVerifier)
      expect(cross.valid).toBe(false)
      expect(cross.error).toMatch(/signature/i)
    })
  })
})