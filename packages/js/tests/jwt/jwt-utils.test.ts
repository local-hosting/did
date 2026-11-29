import { describe, it, expect, beforeEach, vi } from 'vitest'
import {
  JWTUtils,
  clearVerifyCache,
  type JWTSigner,
  type JWTVerifier
} from '../../src/jwt/jwt-utils.js'
import { Buffer } from 'node:buffer'

class MockSigner implements JWTSigner {
  constructor(
    private issuer: string,
    private signFn: (message: Buffer) => Promise<string>
  ) {}

  getIssuer(): string {
    return this.issuer
  }

  async sign(message: Buffer): Promise<string> {
    return this.signFn(message)
  }
}

class MockVerifier implements JWTVerifier {
  constructor(
    private verifyFn: (signature: Buffer, message: Buffer) => Promise<boolean>,
    private identifier?: string
  ) {}

  async verify(signature: Buffer, message: Buffer): Promise<boolean> {
    return this.verifyFn(signature, message)
  }

  getIdentifier(): string {
    return this.identifier || 'unknown'
  }
}

describe('Generic JWT Utils', () => {
  beforeEach(() => clearVerifyCache())

  describe('createJWT', () => {
    it('should create JWT with valid options and signer', async () => {
      const signer = new MockSigner('test-issuer', async () => Buffer.from('mock-signature').toString('hex'))

      const options = {
        subject: 'test-issuer',
        audience: 'test-audience',
        expiresIn: '1h',
        claims: { role: 'admin' }
      }

      const jwt = await JWTUtils.createJWT(options, signer)

      expect(jwt).toBeDefined()
      expect(typeof jwt).toBe('string')
      expect(jwt.split('.').length).toBe(3)
    })

    it('should include issuer in JWT payload', async () => {
      const signer = new MockSigner('my-issuer', async () => 'a'.repeat(128))

      const jwt = await JWTUtils.createJWT(
        { subject: 'my-issuer', audience: 'test', expiresIn: '1h' },
        signer
      )

      const parts = jwt.split('.')
      const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString())

      expect(payload.iss).toBe('my-issuer')
    })

    it('should include custom claims in payload', async () => {
      const signer = new MockSigner('issuer', async () => 'a'.repeat(128))

      const jwt = await JWTUtils.createJWT(
        {
          subject: 'issuer',
          audience: 'test',
          expiresIn: '1h',
          claims: { customField: 'customValue', role: 'admin' }
        },
        signer
      )

      const parts = jwt.split('.')
      const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString())

      expect(payload.customField).toBe('customValue')
      expect(payload.role).toBe('admin')
    })

    it('should set expiration time based on expiresIn', async () => {
      const signer = new MockSigner('issuer', async () => 'a'.repeat(128))
      const beforeCreate = Math.floor(Date.now() / 1000)

      const jwt = await JWTUtils.createJWT(
        {
          subject: 'issuer',
          audience: 'test',
          expiresIn: '1h'
        },
        signer
      )

      const parts = jwt.split('.')
      const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString())

      expect(payload.exp).toBeDefined()
      expect(payload.exp).toBeGreaterThan(beforeCreate + 3500)
      expect(payload.exp).toBeLessThan(beforeCreate + 3700)
    })

    it('should handle different expiresIn formats', async () => {
      const signer = new MockSigner('issuer', async () => 'a'.repeat(128))

      const formats = ['1h', '2h', '30m', '1d']
      for (const format of formats) {
        const jwt = await JWTUtils.createJWT(
          { subject: 'issuer', audience: 'test', expiresIn: format },
          signer
        )
        expect(jwt).toBeDefined()
        expect(jwt.split('.').length).toBe(3)
      }
    })

    it('should reject invalid expiresIn format', async () => {
      const signer = new MockSigner('issuer', async () => 'a'.repeat(128))

      await expect(
        JWTUtils.createJWT({ subject: 'issuer', audience: 'test', expiresIn: 'invalid' }, signer)
      ).rejects.toThrow(/Invalid expiresIn/)
    })

    it('rejects subject that does not match signer issuer', async () => {
      const signer = new MockSigner('did:user:zIssuer', async () => 'a'.repeat(128))
      await expect(
        JWTUtils.createJWT({ subject: 'did:user:zOther', audience: 'aud', expiresIn: '1h' }, signer)
      ).rejects.toThrow(/subject must equal/i)
    })
  })

  describe('verifyJWT', () => {
    let testSigner: MockSigner
    let testVerifier: MockVerifier
    let validJWT: string

    beforeEach(async () => {
      testSigner = new MockSigner('test-issuer', async () => Buffer.from('test-signature').toString('hex'))

      testVerifier = new MockVerifier(async () => true, 'test-verifier')

      validJWT = await JWTUtils.createJWT(
        { subject: 'test-issuer', audience: 'test', expiresIn: '1h' },
        testSigner
      )
    })

    it('should reject verifyJWT without a verifier (use parseJWT for structure-only)', async () => {
      const result = await JWTUtils.verifyJWT(validJWT)

      expect(result.valid).toBe(false)
      expect(result.error).toMatch(/verifier|parseJWT/i)
    })

    it('should verify JWT with verifier', async () => {
      const result = await JWTUtils.verifyJWT(validJWT, testVerifier)

      expect(result.valid).toBe(true)
      expect(result.payload).toBeDefined()
      expect(result.issuer).toBe('test-issuer')
    })

    it('should fail verification with invalid JWT structure', async () => {
      const result = await JWTUtils.verifyJWT('invalid.jwt')

      expect(result.valid).toBe(false)
      expect(result.error).toContain('must have 3 parts')
    })

    it('should fail verification with tampered payload', async () => {
      const parts = validJWT.split('.')
      const tamperedPayload = Buffer.from('{}').toString('base64url')
      const tamperedJWT = `${parts[0]}.${tamperedPayload}.${parts[2]}`

      const result = await JWTUtils.verifyJWT(tamperedJWT, testVerifier)

      expect(result.valid).toBe(false)
    })

    it('should fail verification when signature is invalid', async () => {
      const failingVerifier = new MockVerifier(async () => false)

      const result = await JWTUtils.verifyJWT(validJWT, failingVerifier)

      expect(result.valid).toBe(false)
      expect(result.error).toContain('Invalid JWT signature')
    })

    it('should detect expired JWT', async () => {
      vi.useFakeTimers()
      const issued = new Date('2024-01-01T00:00:00Z')
      vi.setSystemTime(issued)
      const expiredJWT = await JWTUtils.createJWT(
        { subject: 'test-issuer', audience: 'test', expiresIn: '1h' },
        testSigner
      )
      vi.setSystemTime(new Date('2024-01-01T03:00:00Z'))
      const result = await JWTUtils.verifyJWT(expiredJWT, testVerifier)
      vi.useRealTimers()

      expect(result.valid).toBe(false)
      expect(result.error).toContain('expired')
    })

    it('reuses cached verification for the same token', async () => {
      let verifyCalls = 0
      const countingVerifier = new MockVerifier(async () => {
        verifyCalls += 1
        return true
      }, 'counting')

      const first = await JWTUtils.verifyJWT(validJWT, countingVerifier)
      const second = await JWTUtils.verifyJWT(validJWT, countingVerifier)

      expect(first.valid).toBe(true)
      expect(second.valid).toBe(true)
      expect(verifyCalls).toBe(1)
    })

    it('coalesces concurrent verifyJWT calls for the same token', async () => {
      let verifyCalls = 0
      const countingVerifier = new MockVerifier(async () => {
        verifyCalls += 1
        await new Promise(resolve => setTimeout(resolve, 20))
        return true
      }, 'counting-inflight')

      const [a, b, c] = await Promise.all([
        JWTUtils.verifyJWT(validJWT, countingVerifier),
        JWTUtils.verifyJWT(validJWT, countingVerifier),
        JWTUtils.verifyJWT(validJWT, countingVerifier)
      ])

      expect(a.valid && b.valid && c.valid).toBe(true)
      expect(verifyCalls).toBe(1)
    })

    it('should extract payload correctly via parseJWT', () => {
      const result = JWTUtils.parseJWT(validJWT, false)

      expect(result.valid).toBe(true)
      expect(result.payload).toBeDefined()
      expect(result.payload?.sub).toBe('test-issuer')
      expect(result.payload?.aud).toBe('test')
      expect(result.payload?.iss).toBe('test-issuer')
    })

    it('should validate algorithm is ES256K', async () => {
      const now = Math.floor(Date.now() / 1000)
      const header = { alg: 'HS256', typ: 'JWT' }
      const payload = {
        sub: 'test-issuer',
        iss: 'test-issuer',
        aud: 'test',
        exp: now + 3600,
        iat: now,
        jti: 'jti-hs256'
      }

      const encodedHeader = Buffer.from(JSON.stringify(header)).toString('base64url')
      const encodedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url')
      const signature = 'fake-signature'

      const invalidJWT = `${encodedHeader}.${encodedPayload}.${signature}`
      const result = await JWTUtils.verifyJWT(invalidJWT, testVerifier)

      expect(result.valid).toBe(false)
      expect(result.error).toContain('Unsupported algorithm')
    })
  })

  describe('Integration scenarios', () => {
    it('should support round-trip JWT creation and verification', async () => {
      let capturedMessage: Buffer | null = null
      let capturedSignature: Buffer | null = null

      const signer = new MockSigner('app-service', async msg => {
        capturedMessage = msg
        return Buffer.from('signature-data').toString('hex')
      })

      const verifier = new MockVerifier(async (sig, msg) => {
        capturedSignature = sig
        return Buffer.compare(msg, capturedMessage!) === 0
      })

      const jwt = await JWTUtils.createJWT(
        {
          subject: 'app-service',
          audience: 'api-service',
          expiresIn: '2h',
          claims: { permissions: ['read', 'write'] }
        },
        signer
      )

      const result = await JWTUtils.verifyJWT(jwt, verifier)

      expect(result.valid).toBe(true)
      expect(result.payload?.permissions).toEqual(['read', 'write'])
      expect(capturedMessage).toBeDefined()
      expect(capturedSignature).toBeDefined()
    })
  })

  describe('JWT expiry helpers', () => {
    const makeExpJwt = (exp: number): string => {
      const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
      const payload = Buffer.from(JSON.stringify({ exp })).toString('base64url')
      return `${header}.${payload}.signature`
    }

    it('detects expired JWT payloads', () => {
      const jwt = makeExpJwt(1)
      expect(JWTUtils.isJWTExpired(jwt)).toBe(true)
      expect(JWTUtils.isJWTExpiredOrNearExpiry(jwt, 0)).toBe(true)
    })

    it('treats future JWTs as valid when outside refresh lead', () => {
      const exp = Math.floor(Date.now() / 1000) + 7200
      const jwt = makeExpJwt(exp)
      expect(JWTUtils.isJWTExpired(jwt)).toBe(false)
      expect(JWTUtils.isJWTExpiredOrNearExpiry(jwt, 60)).toBe(false)
    })
  })

  describe('kid header consistency (rotation-readiness)', () => {
    const makeJwt = (header: Record<string, unknown>, payload: Record<string, unknown>): string => {
      const nowSec = Math.floor(Date.now() / 1000)
      const iss = typeof payload.iss === 'string' ? payload.iss : 'did:user:zDefault'
      const sub = typeof payload.sub === 'string' ? payload.sub : iss
      const body = {
        aud: 'aud',
        iss,
        sub,
        jti: `test-jti-${nowSec}`,
        exp: nowSec + 3600,
        iat: nowSec,
        ...payload,
        iss,
        sub
      }
      const hdr = {
        alg: 'ES256K',
        typ: 'JWT',
        kid: `${iss}#key-1`,
        ...header
      }
      const encodedHeader = Buffer.from(JSON.stringify(hdr)).toString('base64url')
      const encodedPayload = Buffer.from(JSON.stringify(body)).toString('base64url')
      return `${encodedHeader}.${encodedPayload}.sig`
    }

    it('emits kid = issuer#key-1 when creating a JWT', async () => {
      const signer = new MockSigner('test-issuer', async () => 'a'.repeat(128))
      const jwt = await JWTUtils.createJWT(
        { subject: 'test-issuer', audience: 'aud', expiresIn: '1h' },
        signer
      )
      const header = JSON.parse(Buffer.from(jwt.split('.')[0]!, 'base64url').toString('utf8')) as Record<
        string,
        unknown
      >
      expect(header.kid).toBe('test-issuer#key-1')
    })

    it('rejects JWT whose kid references a different DID than iss', () => {
      const result = JWTUtils.parseJWT(
        makeJwt(
          { alg: 'ES256K', typ: 'JWT', kid: 'did:user:zAttacker#key-1' },
          { iss: 'did:user:zVictim', sub: 'did:user:zVictim', aud: 'a' }
        ),
        false
      )
      expect(result.valid).toBe(false)
      expect(result.error).toMatch(/kid.*issuer|kid.*does not reference/i)
    })

    it('rejects JWT with empty-string kid', () => {
      const result = JWTUtils.parseJWT(
        makeJwt({ alg: 'ES256K', typ: 'JWT', kid: '' }, { iss: 'did:user:zV', sub: 'did:user:zV', aud: 'a' }),
        false
      )
      expect(result.valid).toBe(false)
      expect(result.error).toMatch(/kid.*non-empty|kid.*string/i)
    })

    it('accepts JWT without a kid header', () => {
      const now = Math.floor(Date.now() / 1000)
      const parseResult = JWTUtils.parseJWT(
        makeJwt(
          { alg: 'ES256K', typ: 'JWT' },
          {
            iss: 'did:user:zOK',
            sub: 'did:user:zOK',
            aud: 'a',
            iat: now,
            exp: now + 3600,
            jti: 'test-jti'
          }
        ),
        false
      )
      expect(parseResult.valid).toBe(true)
    })

    it('accepts JWT whose kid matches issuer (did:user#key-N form)', () => {
      const parseResult = JWTUtils.parseJWT(
        makeJwt(
          { alg: 'ES256K', typ: 'JWT', kid: 'did:user:zOK#key-1' },
          { iss: 'did:user:zOK', sub: 'did:user:zOK', aud: 'a', iat: Math.floor(Date.now() / 1000) }
        )
      )
      expect(parseResult.valid).toBe(true)
    })

    it('rejects a kid with no fragment even when it equals the issuer', () => {
      const parseResult = JWTUtils.parseJWT(
        makeJwt(
          { alg: 'ES256K', typ: 'JWT', kid: 'did:user:zOK' },
          { iss: 'did:user:zOK', sub: 'did:user:zOK', aud: 'a', iat: Math.floor(Date.now() / 1000) }
        )
      )
      expect(parseResult.valid).toBe(false)
      expect(parseResult.error).toMatch(/kid.*#key-1/i)
    })
  })

  describe('JWT expiry helpers fail closed', () => {
    it('treats missing or unreadable exp as expired', () => {
      expect(JWTUtils.isJWTExpired('not-a-jwt')).toBe(true)
      expect(JWTUtils.isJWTExpiredOrNearExpiry('a.b.c')).toBe(true)
      const noExp = Buffer.from(JSON.stringify({ sub: 'x' })).toString('base64url')
      const header = Buffer.from(JSON.stringify({ alg: 'ES256K' })).toString('base64url')
      expect(JWTUtils.isJWTExpired(`${header}.${noExp}.sig`)).toBe(true)
    })
  })

  describe('generateChallengeMessage', () => {
    it('rejects CR/LF injection in challenge fields', () => {
      expect(() =>
        JWTUtils.generateChallengeMessage({
          nonce: 'abc',
          hostUrl: 'https://evil.example\nNonce: forged'
        })
      ).toThrow(/CR or LF/i)
      expect(() =>
        JWTUtils.generateChallengeMessage({
          nonce: 'abc',
          additionalFields: { Role: 'admin\nNonce: other' }
        })
      ).toThrow(/CR or LF/i)
    })
  })
})