import { runInNewContext } from 'node:vm'
import { describe, expect, it } from 'vitest'
import { entropyToEnglishMnemonic } from '../../src/crypto/bip39.js'
import { hkdfSha256 } from '../../src/crypto/hkdf.js'
import { pbkdf2Sha256 } from '../../src/crypto/pbkdf2.js'
import { sha256Hex } from '../../src/crypto/sha256.js'

/** Same bytes from another realm (jsdom, iframe, worker): not `instanceof` this realm's Uint8Array. */
function foreign(bytes: Uint8Array): Uint8Array {
  return runInNewContext('Uint8Array.from(values)', { values: [...bytes] }) as Uint8Array
}

const local = Uint8Array.from({ length: 16 }, (_, i) => i)

describe('byte inputs from another realm', () => {
  it('are not instances of the local Uint8Array', () => {
    expect(foreign(local) instanceof Uint8Array).toBe(false)
  })

  it('give the same results as local bytes', async () => {
    const other = foreign(local)
    expect(hkdfSha256(other, other, other, 32)).toEqual(hkdfSha256(local, local, local, 32))
    expect(await pbkdf2Sha256(other, other, 1, 32)).toEqual(await pbkdf2Sha256(local, local, 1, 32))
    expect(sha256Hex(other)).toBe(sha256Hex(local))
    expect(entropyToEnglishMnemonic(other)).toBe(entropyToEnglishMnemonic(local))
  })

  it.each([[[1, 2, 3]], ['abc'], [new Uint16Array(4)], [new ArrayBuffer(8)], [null]])(
    'still refuses values that are not bytes (%#)',
    value => {
      expect(() => sha256Hex(value as never)).toThrowError(
        expect.objectContaining({ code: 'CRYPTO_SHA256_INPUT' })
      )
    }
  )
})
