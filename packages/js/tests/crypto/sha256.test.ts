import { describe, expect, it } from 'vitest'
import { sha256Bytes, sha256Hex } from '../../src/crypto/sha256.js'
import { utf8Encode } from '../../src/platform/bytes.js'

describe('sha256', () => {
  it('matches the empty-string digest', () => {
    expect(sha256Hex(utf8Encode(''))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    )
    expect(sha256Bytes(utf8Encode('')).byteLength).toBe(32)
  })

  it('matches the abc digest', () => {
    expect(sha256Hex(utf8Encode('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    )
  })
})
