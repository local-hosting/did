import { beforeAll, describe, it, expect } from 'vitest'
import {
  canonicalEntitySigningDid,
  entityKindFromDid,
  formatEntityDidUri,
  formatSigningDidUri,
  isDIDEntityString,
  isDidForEntityKind,
  isEntitySigningDid,
  parseEntitySigningDid,
  requireSigningDid,
  signingDidsShareMultibaseKey
} from '../../../src/methods/entity-signing/entity-signing-did.js'
import { getEntitySigningRegistry } from '../../../src/methods/entity-signing/registry.js'
import { configureCryptoParityWireProfile } from '../../fixtures/crypto-parity-wire-profile.js'

const SAMPLE_Z = 'z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH'

beforeAll(() => {
  configureCryptoParityWireProfile()
})

describe('entity-signing did', () => {
  it('lists registered entity methods from active registry', () => {
    const methods = [...getEntitySigningRegistry().methods].sort()
    expect(methods).toEqual(['agent', 'host', 'locker', 'org', 'user', 'view', 'worker'])
  })

  it('formats typed entity URIs', () => {
    expect(formatEntityDidUri('user', SAMPLE_Z)).toBe(`did:user:${SAMPLE_Z}`)
    expect(formatEntityDidUri('locker', SAMPLE_Z)).toBe(`did:locker:${SAMPLE_Z}`)
  })

  it('rejects did:key and parses entity methods', () => {
    expect(parseEntitySigningDid(`did:key:${SAMPLE_Z}`)).toBeNull()
    const locker = parseEntitySigningDid(`did:locker:${SAMPLE_Z}`)
    expect(locker).toMatchObject({ method: 'locker', entityKind: 'locker', multibaseKey: SAMPLE_Z })
  })

  it('narrows with type guards', () => {
    const userDid = `did:user:${SAMPLE_Z}`
    expect(isEntitySigningDid(userDid)).toBe(true)
    expect(isDIDEntityString(userDid)).toBe(true)
    expect(isDidForEntityKind(userDid, 'user')).toBe(true)
    expect(isDidForEntityKind(userDid, 'locker')).toBe(false)
    expect(entityKindFromDid(userDid)).toBe('user')
  })

  it('formatSigningDidUri returns entity URIs', () => {
    expect(formatSigningDidUri('user', SAMPLE_Z)).toBe(`did:user:${SAMPLE_Z}`)
    expect(formatSigningDidUri('agent', SAMPLE_Z)).toBe(`did:agent:${SAMPLE_Z}`)
  })

  it('treats entity DIDs with same multibase key as equivalent', () => {
    const user = `did:user:${SAMPLE_Z}`
    const locker = `did:locker:${SAMPLE_Z}`
    expect(signingDidsShareMultibaseKey(user, locker)).toBe(true)
    expect(canonicalEntitySigningDid(locker, 'locker')).toBe(locker)
  })

  it('requireSigningDid parses typed signing DIDs', () => {
    const user = formatEntityDidUri('user', SAMPLE_Z)
    expect(requireSigningDid(user)).toBe(user)
    expect(() => requireSigningDid('bad')).toThrow(/Invalid signing DID/)
    expect(() => requireSigningDid(`did:key:${SAMPLE_Z}`)).toThrow(/Invalid signing DID/)
  })

  it('rejects fixture host DIDs with readable multibase payloads', () => {
    expect(parseEntitySigningDid('did:host:zSoundHost')).toBeNull()
    expect(() => requireSigningDid('did:host:zSoundHost')).toThrow(/Invalid signing DID/)
    expect(isEntitySigningDid('did:locker:zHost')).toBe(false)
    expect(isEntitySigningDid(`did:key:${SAMPLE_Z}`)).toBe(false)
  })
})