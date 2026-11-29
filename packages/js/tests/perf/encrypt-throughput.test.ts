/**
 * Optional throughput sample (not a conformance gate). Run: `DID_PERF=1 yarn test tests/perf/encrypt-throughput.test.ts`
 */
import { describe, it, expect } from 'vitest'
import { PrivateKey } from '../../src/crypto/keys.js'
import { decryptWithSharedKey, encryptWithSharedKey } from '../../src/crypto/symmetric-aead.js'
import { allocBytes, utf8Encode } from '../../src/platform/bytes.js'

const enabled = process.env.DID_PERF === '1'
const N = enabled ? 1000 : 25

describe.skipIf(!enabled)('encrypt throughput (optional)', () => {
  it('reports ECDH recipient vs shared-key loop counts', async () => {
    const alice = new PrivateKey(allocBytes(32, 0x11))
    const bob = new PrivateKey(allocBytes(32, 0x22))
    const bobPub = await bob.toPublicKey()
    const dek = allocBytes(32, 0x33)
    const aad = utf8Encode('did:example|field')

    const t0 = performance.now()
    for (let i = 0; i < N; i++) {
      const enc = await alice.encrypt(`msg-${i}`, bobPub)
      await bob.decrypt(enc)
    }
    const ecdhMs = performance.now() - t0

    const t1 = performance.now()
    for (let i = 0; i < N; i++) {
      const bundle = await encryptWithSharedKey(dek, `msg-${i}`, aad)
      await decryptWithSharedKey(dek, bundle, aad)
    }
    const sharedMs = performance.now() - t1

    expect(ecdhMs).toBeGreaterThan(0)
    expect(sharedMs).toBeGreaterThan(0)
  })
})

describe('encrypt throughput (ci smoke)', () => {
  it('runs a short shared-key loop when DID_PERF is unset', async () => {
    if (enabled) {
      return
    }
    const dek = allocBytes(32, 0x33)
    const bundle = await encryptWithSharedKey(dek, 'ci')
    expect(await decryptWithSharedKey(dek, bundle)).toBe('ci')
  })
})