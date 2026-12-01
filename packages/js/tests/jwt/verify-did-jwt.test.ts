import { beforeAll, describe, expect, it } from 'vitest'
import { JWTUtils } from '../../src/jwt/jwt-utils.js'
import { verifyDidJWT } from '../../src/jwt/verify-did-jwt.js'
import { configureCryptoParityWireProfile } from '../fixtures/crypto-parity-wire-profile.js'
import { loadParityJwtIdentity } from '../fixtures/jwt-signing-harness.js'

describe('verifyDidJWT', () => {
  beforeAll(() => {
    configureCryptoParityWireProfile()
  })

  it('resolves issuer DID and verifies with required audience', async () => {
    const user = await loadParityJwtIdentity('alpha')
    const jwt = await JWTUtils.createJWT(
      { subject: user.did, audience: 'did:host:service-a', expiresIn: '1h' },
      user.signer
    )
    const ok = await verifyDidJWT(jwt, { audience: 'did:host:service-a' })
    expect(ok.valid).toBe(true)
    expect(ok.issuer).toBe(user.did)

    const badAud = await verifyDidJWT(jwt, { audience: 'did:host:other' })
    expect(badAud.valid).toBe(false)
    expect(badAud.error).toMatch(/audience mismatch/i)
  })

  it('requires audience', async () => {
    const user = await loadParityJwtIdentity('alpha')
    const jwt = await JWTUtils.createJWT(
      { subject: user.did, audience: 'did:host:service-a', expiresIn: '1h' },
      user.signer
    )
    await expect(verifyDidJWT(jwt, { audience: '' })).rejects.toThrow(/audience/i)
  })
})
