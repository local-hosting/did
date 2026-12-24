import { describe, expect, it } from 'vitest'
import {
  decryptSharedKeyBytes,
  decryptWithSharedKey,
  encryptSharedKeyBytes,
  encryptWithSharedKey,
  isSharedKeyCiphertext
} from '../../src/crypto/symmetric-aead.js'
import { allocBytes, utf8Encode } from '../../src/platform/bytes.js'

describe('encryptWithSharedKey / decryptWithSharedKey', () => {
  const key = allocBytes(32, 7)
  const aad = utf8Encode('locker:did:subject:field-name')

  it('round-trips UTF-8 plaintext with AAD', async () => {
    const message = 'Hello, locker PII'
    const enc = await encryptWithSharedKey(key, message, aad)
    expect(enc.iv.length).toBeGreaterThan(0)
    expect(enc.ct.length).toBeGreaterThan(0)
    expect(enc.tag.length).toBeGreaterThan(0)
    const out = await decryptWithSharedKey(key, enc, aad)
    expect(out).toBe(message)
  })

  it('round-trips empty string and unicode without AAD', async () => {
    const enc0 = await encryptWithSharedKey(key, '')
    expect(await decryptWithSharedKey(key, enc0)).toBe('')
    const u = '你好 café'
    const encU = await encryptWithSharedKey(key, utf8Encode(u))
    expect(await decryptWithSharedKey(key, encU)).toBe(u)
  })

  it('rejects binary plaintext on the text path instead of corrupting it', async () => {
    const enc = await encryptWithSharedKey(key, new Uint8Array([0, 255, 254, 128, 1]))
    await expect(decryptWithSharedKey(key, enc)).rejects.toMatchObject({ code: 'CRYPTO_SHARED_DECRYPT' })
  })

  it('fails decrypt when AAD mismatches', async () => {
    const enc = await encryptWithSharedKey(key, 'secret', aad)
    await expect(decryptWithSharedKey(key, enc, utf8Encode('other'))).rejects.toThrow()
  })

  it('fails decrypt with wrong key', async () => {
    const enc = await encryptWithSharedKey(key, 'secret', aad)
    const other = allocBytes(32, 9)
    await expect(decryptWithSharedKey(other, enc, aad)).rejects.toThrow()
  })

  it('throws when key is not 32 bytes', async () => {
    const short = allocBytes(16, 1)
    await expect(encryptWithSharedKey(short, 'x')).rejects.toMatchObject({ code: 'CRYPTO_SHARED_KEYLEN' })
  })

  it('throws when IV length is wrong after decode', async () => {
    const enc = await encryptWithSharedKey(key, 'x')
    await expect(
      decryptWithSharedKey(key, { ...enc, iv: btoa(String.fromCharCode(1, 2, 3)) })
    ).rejects.toMatchObject({ code: 'CRYPTO_SHARED_IV' })
  })
})

describe('encryptSharedKeyBytes / decryptSharedKeyBytes', () => {
  const key = allocBytes(32, 7)
  const aad = utf8Encode('locker:did:subject:field-name')

  it('round-trips binary plaintext with AAD', async () => {
    const plain = new Uint8Array([0, 255, 254, 128, 1])
    const boxed = await encryptSharedKeyBytes(key, plain, aad)
    expect(boxed.iv.byteLength).toBe(12)
    expect(boxed.ciphertext.byteLength).toBeGreaterThanOrEqual(16)
    expect(await decryptSharedKeyBytes(key, boxed, aad)).toEqual(plain)
  })

  it('fails decrypt when AAD mismatches', async () => {
    const boxed = await encryptSharedKeyBytes(key, 'secret', aad)
    await expect(decryptSharedKeyBytes(key, boxed, utf8Encode('other'))).rejects.toMatchObject({
      code: 'CRYPTO_SHARED_DECRYPT'
    })
  })

  it('throws when IV length is wrong', async () => {
    const boxed = await encryptSharedKeyBytes(key, 'x')
    await expect(
      decryptSharedKeyBytes(key, { iv: new Uint8Array([1, 2, 3]), ciphertext: boxed.ciphertext })
    ).rejects.toMatchObject({ code: 'CRYPTO_SHARED_IV' })
  })

  it('accepts a valid JSON wire object and rejects a short IV', async () => {
    const boxed = await encryptWithSharedKey(key, 'wire')
    expect(isSharedKeyCiphertext(boxed)).toBe(true)
    expect(isSharedKeyCiphertext({ iv: 'AQID', ct: boxed.ct, tag: boxed.tag })).toBe(false)
    expect(isSharedKeyCiphertext({ iv: boxed.iv, ct: boxed.ct })).toBe(false)
  })
})