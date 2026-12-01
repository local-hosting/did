/** Cross-SDK parity against `vectors/crypto-parity.vectors.json`. */
import { describe, it, expect, beforeAll } from 'vitest'
import { Buffer } from 'node:buffer'
import { mnemonicToSeed } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import vectors from '../../../../vectors/crypto-parity.vectors.json' with { type: 'json' }
import {
  PrivateKey,
  PublicKey,
  deriveSigningPrivateKeyFromSeed,
} from '../../src/crypto/keys.js'
import { buildEcdhAesGcmWireBase64 } from '../../src/testing/index.js'
import { addMulticodecPrefix } from '../../src/crypto/multicodec.js'
import {
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey
} from '../../src/methods/entity-signing/entity-signing-did.js'
import { extractPublicKeyForAuth } from '../../src/resolve/verify-via-vm.js'
import {
  configureCryptoParityWireProfile,
  signingKeyHkdfSaltFromParityVectors
} from '../fixtures/crypto-parity-wire-profile.js'

const hkdfSalt = { salt: signingKeyHkdfSaltFromParityVectors() }

beforeAll(() => {
  configureCryptoParityWireProfile()
})

async function keysFromMnemonic(mnemonic: string) {
  const seed = Buffer.from(await mnemonicToSeed(mnemonic, '', wordlist))
  const privateKeyBuffer = deriveSigningPrivateKeyFromSeed(seed, 'user', hkdfSalt)
  const privateKey = new PrivateKey(privateKeyBuffer)
  const publicKey = await privateKey.toPublicKey()
  return { privateKey, publicKey }
}

function signingDidFromPublicKey(publicKey: PublicKey): string {
  const multibase = multibaseKeyIdFromPublicKey(publicKey, addMulticodecPrefix)
  return formatEntityDidUri('user', multibase)
}

function tryExtractSigningPublicKeyHex(did: string): string | null {
  try {
    return extractPublicKeyForAuth(did).toHex()
  } catch {
    return null
  }
}

describe('crypto parity vectors (cross-SDK)', () => {
  it('fixture schema is supported', () => {
    expect(vectors.schema).toBe('identity-crypto-parity-v1')
    expect(vectors.curve).toBe('secp256k1')
    expect(vectors.hash).toBe('sha256')
    expect(vectors.options).toEqual({ prehash: true, lowS: true, extraEntropy: false })
  })

  it('mnemonic -> (privateKey, publicKey, did) matches golden for every role', async () => {
    for (const row of vectors.identities) {
      const { privateKey, publicKey } = await keysFromMnemonic(row.mnemonic)
      expect(privateKey.toHex(), `${row.id}.privateKey`).toBe(row.privateKeyHex)
      expect(publicKey.toHex(), `${row.id}.publicKey`).toBe(row.publicKeyHex)
      expect(signingDidFromPublicKey(publicKey), `${row.id}.did`).toBe(row.did)

      const extracted = tryExtractSigningPublicKeyHex(row.did)
      expect(extracted, `${row.id}.compressed`).not.toBeNull()
      expect(extracted, `${row.id}.compressed`).toBe(row.publicKeyCompressedHex)
    }
  })

  it('sign (deterministic RFC 6979) produces byte-identical signatures', async () => {
    const byId = new Map(vectors.identities.map(i => [i.id, i]))
    for (const row of vectors.sign) {
      const identity = byId.get(row.identityId)!
      const pk = new PrivateKey(Buffer.from(identity.privateKeyHex, 'hex'))
      const msg = Buffer.from(row.messageUtf8Hex, 'hex')
      const sigHex = await pk.signMessage(msg)
      expect(sigHex, row.id).toBe(row.signatureHex)
    }
  })

  it('verifyHappy: golden signatures verify against golden public keys', async () => {
    const byId = new Map(vectors.identities.map(i => [i.id, i]))
    for (const row of vectors.verifyHappy) {
      const identity = byId.get(row.identityId)!
      const pub = new PublicKey(Buffer.from(identity.publicKeyHex, 'hex'))
      const msg = Buffer.from(row.messageUtf8Hex, 'hex')
      const ok = await pub.verifyMessage(row.signatureHex, msg)
      expect(ok, row.id).toBe(true)
    }
  })

  it('verifyReject: malformed/tampered signatures must all verify false', async () => {
    const byId = new Map(vectors.identities.map(i => [i.id, i]))
    for (const row of vectors.verifyReject) {
      const identity = byId.get(row.identityId)!
      const pub = new PublicKey(Buffer.from(identity.publicKeyHex, 'hex'))
      const msg = Buffer.from(row.messageUtf8Hex, 'hex')
      const ok = await pub.verifyMessage(row.signatureHex, msg).catch(() => false)
      expect(ok, `${row.id} (${row.reason})`).toBe(false)
    }
  })

  it('encrypt: fixed ephemeral+nonce wire decrypts to golden plaintext', async () => {
    const byId = new Map(vectors.identities.map(i => [i.id, i]))
    for (const row of vectors.encrypt) {
      const recipient = byId.get(row.recipientIdentityId)!
      const priv = new PrivateKey(Buffer.from(recipient.privateKeyHex, 'hex'))
      const plain = Buffer.from(row.plaintextUtf8Hex, 'hex').toString('utf8')
      const decrypted = await priv.decrypt(row.wireBase64)
      expect(decrypted, row.id).toBe(plain)
    }
  })

  it('encrypt: buildEcdhAesGcmWireBase64 matches golden wireBase64', async () => {
    const byId = new Map(vectors.identities.map(i => [i.id, i]))
    for (const row of vectors.encrypt) {
      const recipient = byId.get(row.recipientIdentityId)!
      const recipientPub = new PublicKey(Buffer.from(recipient.publicKeyHex, 'hex'))
      const msg = Buffer.from(row.plaintextUtf8Hex, 'hex')
      const wire = await buildEcdhAesGcmWireBase64(
        msg,
        recipientPub,
        Uint8Array.from(Buffer.from(row.ephemeralPrivateKeyHex, 'hex')),
        Uint8Array.from(Buffer.from(row.nonceHex, 'hex'))
      )
      expect(wire, row.id).toBe(row.wireBase64)
    }
  })

  it('didParse: valid secp256k1 entity DIDs parse; non-secp256k1 / malformed reject', () => {
    for (const row of vectors.didParse) {
      const hex = tryExtractSigningPublicKeyHex(row.did)
      if (row.expect === 'ok') {
        expect(hex, row.id).not.toBeNull()
        expect(hex, row.id).toBe(row.expectedPublicKeyHex)
      } else {
        expect(hex, row.id).toBeNull()
      }
    }
  })

  it('deriveSigningPrivateKeyFromSeed honors fixture HKDF salt from wireDomains', async () => {
    const row = vectors.identities[0]!
    const seed = Buffer.from(await mnemonicToSeed(row.mnemonic, '', wordlist))
    const derived = deriveSigningPrivateKeyFromSeed(seed, 'user', hkdfSalt)
    expect(Buffer.from(derived).toString('hex')).toBe(row.privateKeyHex)
  })
})