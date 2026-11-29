import { describe, expect, it } from 'vitest'
import { base64url } from '@scure/base'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { Buffer } from 'node:buffer'
import { JWTUtils } from '../../src/jwt/jwt-utils.js'
import { PrivateKey, PublicKey } from '../../src/crypto/keys.js'
import { loadParityJwtIdentity } from '../fixtures/jwt-signing-harness.js'

describe('jwt security regression', () => {
  it('rejects iss !== sub at parse time', () => {
    const parsed = JWTUtils.parseJWT(
      'eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJhIiwiYXVkIjoiYiIsImV4cCI6OTk5OTk5OTk5OSwiaWF0IjoxLCJpc3MiOiJjIn0.sig',
      false
    )
    expect(parsed.valid).toBe(false)
    expect(parsed.error).toMatch(/iss must equal sub/i)
  })

  it('rejects impersonation token where iss !== sub', () => {
    const hostDid = 'did:host:z6MkHostExample'
    const attackerDid = 'did:user:z6MkAttacker'
    const victimDid = 'did:user:z6MkVictim'
    const header = { alg: 'ES256K', typ: 'JWT', kid: `${attackerDid}#key-1` }
    const payload = {
      iss: attackerDid,
      sub: victimDid,
      aud: hostDid,
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      jti: 'forged-jti-1'
    }
    const headerB64 = base64url.encode(new TextEncoder().encode(JSON.stringify(header)))
    const payloadB64 = base64url.encode(new TextEncoder().encode(JSON.stringify(payload)))
    const token = `${headerB64}.${payloadB64}.Zm9v`

    const parsed = JWTUtils.parseJWT(token, false)
    expect(parsed.valid).toBe(false)
    expect(parsed.error).toMatch(/iss must equal sub/i)
  })

  it('rejects same-prefix JWT forgery (re-signed payload with stolen signature)', async () => {
    const user = await loadParityJwtIdentity('alpha')
    const audience = await loadParityJwtIdentity('beta')
    const legit = await JWTUtils.createJWT(
      { subject: user.did, audience: audience.did, expiresIn: '1h' },
      user.signer
    )
    const parts = legit.split('.')
    expect(parts.length).toBe(3)
    const [headerB64, payloadB64, sigB64] = parts
    const forgedPayload = {
      ...(JSON.parse(new TextDecoder().decode(base64url.decode(payloadB64))) as Record<string, unknown>),
      aud: 'did:host:forged-audience',
      jti: 'forged-jti',
      exp: Math.floor(Date.now() / 1000) + 86400 * 365
    }
    const forgedPayloadB64 = base64url.encode(new TextEncoder().encode(JSON.stringify(forgedPayload)))
    const forgedToken = `${headerB64}.${forgedPayloadB64}.${sigB64}`

    const verified = await JWTUtils.verifyJWT(forgedToken, user.verifier)
    expect(verified.valid).toBe(false)
  })

  it('does not verify when noble prehash:false would have accepted truncated input', async () => {
    const sk = secp256k1.utils.randomSecretKey()
    const pk = secp256k1.getPublicKey(sk, true)
    const messageA = Buffer.from(`${'a'.repeat(200)}`, 'utf8')
    const messageB = Buffer.concat([messageA.subarray(0, 32), Buffer.from('different-rest', 'utf8')])
    const sigFalse = secp256k1.sign(messageA, sk, { prehash: false, lowS: true })
    expect(secp256k1.verify(sigFalse, messageB, pk, { prehash: false, lowS: true })).toBe(true)

    const pub = new PublicKey(Buffer.from(pk))
    expect(await pub.verifyMessage(messageB, Buffer.from(sigFalse).toString('hex'))).toBe(false)
  })

  it('rejects verified JWT when audience binding does not match', async () => {
    const user = await loadParityJwtIdentity('alpha')
    const jwt = await JWTUtils.createJWT(
      { subject: user.did, audience: 'did:host:service-a', expiresIn: '1h' },
      user.signer
    )
    const ok = await JWTUtils.verifyJWT(jwt, user.verifier, { audience: 'did:host:service-a' })
    expect(ok.valid).toBe(true)
    const bad = await JWTUtils.verifyJWT(jwt, user.verifier, { audience: 'did:host:service-b' })
    expect(bad.valid).toBe(false)
    expect(bad.error).toMatch(/audience mismatch/i)
  })
})