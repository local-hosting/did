import { beforeEach, describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { PrivateKey, type PublicKey } from '../../src/crypto/keys.js'
import {
  decryptFromSender,
  decryptFromSenderToBytes,
  encryptForRecipient
} from '../../src/crypto/recipient-crypto.js'

describe('recipient-crypto', () => {
  let sender: PrivateKey
  let recipientPub: PublicKey

  beforeEach(async () => {
    sender = new PrivateKey(Buffer.alloc(32, 3))
    recipientPub = await sender.toPublicKey()
  })

  it('encryptForRecipient round-trips with recipient private key', async () => {
    const plain = 'sealed-payload-' + 'ab'.repeat(16)
    const enc = await encryptForRecipient(plain, recipientPub)
    expect(typeof enc).toBe('string')
    expect(enc).not.toEqual(plain)
    const dec = await decryptFromSender(enc, sender)
    expect(dec).toEqual(plain)
  })

  it('round-trips binary plaintext via decryptFromSenderToBytes', async () => {
    const binary = new Uint8Array([0, 255, 254, 128, 1])
    const enc = await encryptForRecipient(binary, recipientPub)
    expect(await decryptFromSenderToBytes(enc, sender)).toEqual(binary)
  })

  it('rejects binary plaintext on the text path instead of corrupting it', async () => {
    const enc = await encryptForRecipient(new Uint8Array([0, 255, 254, 128, 1]), recipientPub)
    await expect(decryptFromSender(enc, sender)).rejects.toThrow(/not valid UTF-8/)
  })
})