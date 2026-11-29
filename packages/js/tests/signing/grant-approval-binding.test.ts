import { describe, expect, it } from 'vitest'
import { Buffer } from 'buffer'
import { PrivateKey } from '../../src/crypto/keys.js'
import {
  buildGrantApprovalBindingPayload,
  canonicalGrantApprovalBindingMessage,
  hashSeekerCiphertext,
  signGrantApprovalBinding,
  verifyGrantApprovalBindingSignature
} from '../../src/signing/grant-approval-binding.js'

describe('grant-approval-binding', () => {
  it('builds stable canonical message and verifies host signature', async () => {
    const pk = new PrivateKey(Buffer.alloc(32, 1))
    const payload = buildGrantApprovalBindingPayload({
      grantId: 'grant-abc',
      boundDid: 'did:resource:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
      seekerCiphertext: 'ephemeral:ciphertext:material'
    })
    expect(payload.v).toBe(1)
    expect(payload.seekerCiphertextHash).toBe(hashSeekerCiphertext('ephemeral:ciphertext:material'))
    const message = canonicalGrantApprovalBindingMessage(payload)
    expect(message).to.match(/"grantId":"grant-abc"/)
    expect(message.indexOf('"boundDid"')).toBeLessThan(message.indexOf('"grantId"'))

    const sig = await signGrantApprovalBinding(pk, payload)
    const pub = await pk.toPublicKey()
    const ok = await verifyGrantApprovalBindingSignature(pub, payload, sig)
    expect(ok).toBe(true)
  })

  it('rejects tampered ciphertext hash', async () => {
    const pk = new PrivateKey(Buffer.alloc(32, 1))
    const payload = buildGrantApprovalBindingPayload({
      grantId: 'g1',
      boundDid: 'did:resource:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
      seekerCiphertext: 'sealed-a'
    })
    const sig = await signGrantApprovalBinding(pk, payload)
    const tampered = buildGrantApprovalBindingPayload({
      grantId: 'g1',
      boundDid: 'did:resource:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH',
      seekerCiphertext: 'sealed-b'
    })
    const pub = await pk.toPublicKey()
    const ok = await verifyGrantApprovalBindingSignature(pub, tampered, sig)
    expect(ok).toBe(false)
  })
})