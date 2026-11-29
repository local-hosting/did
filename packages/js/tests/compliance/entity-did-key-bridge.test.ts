import { describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { PrivateKey } from '../../src/crypto/keys.js'
import { addMulticodecPrefix } from '../../src/crypto/multicodec.js'
import {
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey,
  parseEntitySigningDid
} from '../../src/methods/entity-signing/entity-signing-did.js'
import { entityDidToDidKey, extractPublicKeyFromDidKeySync } from '../../src/methods/key/key-extract.js'
import { toDidKey } from '../../src/methods/entity-signing/entity-method.js'

describe('entity signing ↔ did:key bridge', () => {
  it('toDidKey preserves multibase payload across methods', async () => {
    const pub = await new PrivateKey(Buffer.alloc(32, 4)).toPublicKey()
    const multibase = multibaseKeyIdFromPublicKey(pub, addMulticodecPrefix)
    const entityDid = formatEntityDidUri('user', multibase)
    const keyDid = toDidKey(entityDid)
    expect(keyDid).toMatch(/^did:key:z/)
    expect(entityDidToDidKey(entityDid)).toBe(keyDid)
    const fromEntity = parseEntitySigningDid(entityDid)
    expect(fromEntity?.multibaseKey).toBe(multibase)
    const entityBytes = extractPublicKeyFromDidKeySync(keyDid!)
    expect(entityBytes && Buffer.from(entityBytes).toString('hex')).toBe(pub.toHex())
  })
})