import { describe, expect, it } from 'vitest'
import { pbkdf2Sha256 } from '../../src/crypto/pbkdf2.js'
import { bytesToHexString, utf8Encode } from '../../src/platform/bytes.js'

describe('pbkdf2Sha256', () => {
  it('matches the RFC 7914 / PBKDF2-HMAC-SHA256 password/salt vector', async () => {
    const derived = await pbkdf2Sha256(utf8Encode('password'), utf8Encode('salt'), 1, 32)
    expect(bytesToHexString(derived)).toBe(
      '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b'
    )
  })

  it('rejects a non-positive iteration count', async () => {
    await expect(pbkdf2Sha256(utf8Encode('password'), utf8Encode('salt'), 0, 32)).rejects.toMatchObject({
      code: 'CRYPTO_PBKDF2_ITERATIONS'
    })
  })
})
