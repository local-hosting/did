import { describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { decodeBase64ToBytes, encodeBytesToBase64 } from '../../src/platform/bytes.js'
import { PrivateKey } from '../../src/crypto/keys.js'

describe('ECDH ephemeral binding (J-L1)', () => {
  it('rejects ciphertext when ephemeral compressed prefix is flipped', async () => {
    const recipient = new PrivateKey(Buffer.alloc(32, 5))
    const recipientPub = await recipient.toPublicKey()
    const sender = new PrivateKey(Buffer.alloc(32, 3))
    const wire = await sender.encryptForRecipient('bind-ephemeral', recipientPub)

    const bytes = decodeBase64ToBytes(wire)
    expect(bytes[0]).toBe(0x01)
    const prefix = bytes[1]
    expect(prefix === 0x02 || prefix === 0x03).toBe(true)
    bytes[1] = prefix === 0x02 ? 0x03 : 0x02
    const tampered = encodeBytesToBase64(bytes)

    await expect(recipient.decrypt(tampered)).rejects.toThrow(/Decrypt/i)
  })
})
