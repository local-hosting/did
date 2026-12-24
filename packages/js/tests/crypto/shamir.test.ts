import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { combineShares, splitSecret } from '../../src/crypto/shamir.js'
import { bytesToHexString, toBytes, utf8Encode } from '../../src/platform/bytes.js'

const vectors = JSON.parse(
  readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), '../../../../vectors/shamir-parity.vectors.json'),
    'utf8'
  )
) as {
  schema: string
  secretHex: string
  shares: Array<{ index: number; threshold: number; valueHex: string }>
  combineIndexes: number[]
}

describe('splitSecret / combineShares', () => {
  const secret = utf8Encode('member-entropy-16')

  it('round-trips a 2-of-3 split from any two shares', () => {
    const shares = splitSecret(secret, 2, 3)
    expect(shares).toHaveLength(3)
    expect(shares.map((share) => share.index).sort((a, b) => a - b)).toEqual([1, 2, 3])
    expect(combineShares([shares[0]!, shares[1]!])).toEqual(secret)
    expect(combineShares([shares[0]!, shares[2]!])).toEqual(secret)
    expect(combineShares([shares[1]!, shares[2]!])).toEqual(secret)
  })

  it('rejects combine when fewer than threshold shares are present', () => {
    const shares = splitSecret(secret, 2, 3)
    expect(() => combineShares([shares[0]!])).toThrowError(/threshold/i)
  })

  it('rejects duplicate share indexes', () => {
    const shares = splitSecret(secret, 2, 3)
    expect(() => combineShares([shares[0]!, shares[0]!])).toThrowError(/duplicate/i)
  })

  it('rejects mismatched share lengths', () => {
    const shares = splitSecret(secret, 2, 3)
    const other = splitSecret(utf8Encode('other-secret-bytes'), 2, 3)
    expect(() =>
      combineShares([
        shares[0]!,
        { ...other[1]!, value: other[1]!.value }
      ])
    ).toThrowError(/length/i)
  })

  it('combines the golden share fixture', () => {
    expect(vectors.schema).toBe('shamir-parity-v1')
    const selected = vectors.shares
      .filter((share) => vectors.combineIndexes.includes(share.index))
      .map((share) => ({
        index: share.index,
        threshold: share.threshold,
        value: toBytes(share.valueHex, 'hex')
      }))
    expect(bytesToHexString(combineShares(selected))).toBe(vectors.secretHex)
  })

  it('rejects invalid split parameters', () => {
    expect(() => splitSecret(secret, 1, 3)).toThrowError(/threshold/i)
    expect(() => splitSecret(secret, 3, 2)).toThrowError(/share/i)
    expect(() => splitSecret(new Uint8Array(), 2, 3)).toThrowError(/secret/i)
  })
})
