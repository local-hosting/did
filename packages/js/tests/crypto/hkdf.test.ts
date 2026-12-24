import { describe, expect, it } from 'vitest'
import { hkdfSha256 } from '../../src/crypto/hkdf.js'
import { utf8Encode } from '../../src/platform/bytes.js'

describe('hkdfSha256', () => {
  const ikm = utf8Encode('input-key-material')
  const salt = utf8Encode('app-owned-salt')
  const info = utf8Encode('app-owned-info')

  it('derives a stable 32-byte key for the same inputs', () => {
    const a = hkdfSha256(ikm, salt, info, 32)
    const b = hkdfSha256(ikm, salt, info, 32)
    expect(a.byteLength).toBe(32)
    expect(a).toEqual(b)
  })

  it('changes output when info changes', () => {
    const a = hkdfSha256(ikm, salt, info, 32)
    const b = hkdfSha256(ikm, salt, utf8Encode('other-info'), 32)
    expect(a).not.toEqual(b)
  })

  it('rejects a non-positive length', () => {
    expect(() => hkdfSha256(ikm, salt, info, 0)).toThrowError(
      expect.objectContaining({ code: 'CRYPTO_HKDF_LENGTH' })
    )
  })
})
