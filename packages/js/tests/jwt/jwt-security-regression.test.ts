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

  it('rejects empty audience or subject bindings after an unbound verification is cached', async () => {
    const user = await loadParityJwtIdentity('alpha')
    const audience = 'did:host:service-a'
    const jwt = await JWTUtils.createJWT({ subject: user.did, audience, expiresIn: '1h' }, user.signer)
    expect((await JWTUtils.verifyJWT(jwt, user.verifier)).valid).toBe(true)
    expect((await JWTUtils.verifyJWT(jwt, user.verifier, { audience })).valid).toBe(true)

    expect((await JWTUtils.verifyJWT(jwt, user.verifier, { audience: '' })).valid).toBe(false)
    expect((await JWTUtils.verifyJWT(jwt, user.verifier, { subject: '' })).valid).toBe(false)
    expect((await JWTUtils.verifyJWT(jwt, user.verifier, { audience, subject: '' })).valid).toBe(false)
  })

  it('rejects did claim that disagrees with sub', () => {
    const now = Math.floor(Date.now() / 1000)
    const header = { alg: 'ES256K', typ: 'JWT' }
    const payload = {
      iss: 'did:user:zVictim',
      sub: 'did:user:zVictim',
      did: 'did:user:zAttacker',
      aud: 'did:host:svc',
      exp: now + 3600,
      iat: now,
      jti: 'did-mismatch'
    }
    const headerB64 = base64url.encode(new TextEncoder().encode(JSON.stringify(header)))
    const payloadB64 = base64url.encode(new TextEncoder().encode(JSON.stringify(payload)))
    const parsed = JWTUtils.parseJWT(`${headerB64}.${payloadB64}.Zm9v`, false)
    expect(parsed.valid).toBe(false)
    expect(parsed.error).toMatch(/did claim must equal sub/i)
  })

  it('rejects iat below zero and exp before iat', () => {
    const header = { alg: 'ES256K', typ: 'JWT' }
    const headerB64 = base64url.encode(new TextEncoder().encode(JSON.stringify(header)))
    const negIat = {
      iss: 'did:user:zA',
      sub: 'did:user:zA',
      aud: 'did:host:svc',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: -1,
      jti: 'neg-iat'
    }
    const negTok = `${headerB64}.${base64url.encode(new TextEncoder().encode(JSON.stringify(negIat)))}.Zm9v`
    const negParsed = JWTUtils.parseJWT(negTok, false)
    expect(negParsed.valid).toBe(false)
    expect(negParsed.error).toMatch(/non-negative|iat/i)

    const now = Math.floor(Date.now() / 1000)
    const expBefore = {
      iss: 'did:user:zA',
      sub: 'did:user:zA',
      aud: 'did:host:svc',
      exp: now,
      iat: now + 10,
      jti: 'exp-before-iat'
    }
    const expTok = `${headerB64}.${base64url.encode(new TextEncoder().encode(JSON.stringify(expBefore)))}.Zm9v`
    const expParsed = JWTUtils.parseJWT(expTok, false)
    expect(expParsed.valid).toBe(false)
    expect(expParsed.error).toMatch(/exp must be greater than or equal to iat|issued in the future/i)
  })

  it('PrivateKey toString/toJSON do not leak hex (J-M3)', async () => {
    const user = await loadParityJwtIdentity('alpha')
    expect(String(user.privateKey)).toBe('[PrivateKey]')
    expect(JSON.stringify(user.privateKey)).toBe('"[PrivateKey]"')
    expect(user.privateKey.toHex()).toMatch(/^[0-9a-f]{64}$/)
  })
})