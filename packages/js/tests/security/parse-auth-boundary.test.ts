import { describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { PrivateKey } from '../../src/crypto/keys.js'
import { addMulticodecPrefix } from '../../src/crypto/multicodec.js'
import {
  canonicalEntitySigningDid,
  entityKindFromDid,
  entityKindFromDidLoose,
  formatEntityDidUri,
  isValidSigningMultibaseKey,
  multibaseKeyIdFromPublicKey,
  parseEntitySigningDid,
  requireSigningDid
} from '../../src/methods/entity-signing/entity-signing-did.js'
import { extractPublicKeyForAuth } from '../../src/resolve/verify-via-vm.js'

describe('parse vs authenticate boundary', () => {
  it('entityKindFromDidLoose may label invalid multibase; strict parse returns null', () => {
    expect(entityKindFromDidLoose('did:host:zSoundHost')).toBe('host')
    expect(parseEntitySigningDid('did:host:zSoundHost')).toBeNull()
    expect(() => requireSigningDid('did:host:zSoundHost')).toThrow()
  })

  it('canonicalEntitySigningDid does not mint URI from invalid multibase', () => {
    expect(canonicalEntitySigningDid('zSoundHost', 'user')).toBe('zSoundHost')
    expect(isValidSigningMultibaseKey('zSoundHost')).toBe(false)
  })

  it('strict entity DID authenticates via resolve extract path', async () => {
    const pub = await new PrivateKey(Buffer.alloc(32, 1)).toPublicKey()
    const multibase = multibaseKeyIdFromPublicKey(pub, addMulticodecPrefix)
    const good = formatEntityDidUri('user', multibase)
    expect(entityKindFromDid(good)).toBe('user')
    const hex = extractPublicKeyForAuth(good).toHex()
    expect(hex).toMatch(/^[0-9a-f]+$/)
  })
})