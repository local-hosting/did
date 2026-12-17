import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { mnemonicToSeedSync } from '@scure/bip39'
import { base64urlnopad } from '@scure/base'
import {
  QuantumIdentity, encryptQuantum, parseQuantumPublicIdentity, quantumSignatureAlgorithm,
  verifyQuantumIdentity, verifyQuantumSignature, type QuantumSigner
} from '../../src/experimental/quantum.js'
import { colorFromDid, nameFromDid, DEFAULT_DISPLAY_REGISTRY } from '../../src/display/index.js'

const fixture = JSON.parse(readFileSync(new URL('../../../../vectors/quantum-experimental.vectors.json', import.meta.url), 'utf8'))
const supports = typeof SubtleCrypto.supports === 'function' &&
  SubtleCrypto.supports('importKey', 'ML-DSA-65') &&
  SubtleCrypto.supports('importKey', 'MLKEM768-X25519')
const seed = mnemonicToSeedSync(fixture.mnemonic)
const message = new TextEncoder().encode('offline operation')

function tamper(value: string): string {
  const data = base64urlnopad.decode(value)
  data[0] ^= 1
  return base64urlnopad.encode(data)
}

describe('experimental quantum profile', () => {
  it.skipIf(!supports)('recovers the same DID and display from the shared mnemonic vector', async () => {
    const first = await QuantumIdentity.fromSeed(seed)
    const second = await QuantumIdentity.fromSeed(seed)
    expect(first.publicIdentity.did).toBe(fixture.did)
    expect(second.publicIdentity.did).toBe(fixture.did)
    expect(second.publicIdentity.xWing).toBe(first.publicIdentity.xWing)
    expect(nameFromDid(fixture.did, { kind: 'user', registry: DEFAULT_DISPLAY_REGISTRY })).toBe(fixture.name)
    expect(colorFromDid(fixture.did, { registry: DEFAULT_DISPLAY_REGISTRY })).toBe(fixture.color)
    await expect(QuantumIdentity.fromSeed(new Uint8Array(32))).rejects.toThrow('64-byte')
  })

  describe('experimental portable quantum backend', () => {
    const options = { backend: 'portable' } as const

    it('recovers the shared identity and performs hybrid operations', async () => {
      const identity = await QuantumIdentity.fromSeed(seed, options)
      const signer: QuantumSigner = identity
      expect(signer.algorithm).toBe(quantumSignatureAlgorithm)
      const pub = identity.publicIdentity
      expect(parseQuantumPublicIdentity(pub)).toEqual(pub)
      expect(() => parseQuantumPublicIdentity({ ...pub, binding: {} })).toThrow()
      expect(pub.did).toBe(fixture.did)
      expect(await verifyQuantumIdentity(pub, pub.did, options)).toBe(true)
      const signature = await identity.sign(message)
      expect(await verifyQuantumSignature(pub, pub.did, message, signature, options)).toBe(true)
      expect(await verifyQuantumSignature(pub, pub.did, message, { ...signature, ed25519: tamper(signature.ed25519) }, options)).toBe(false)
      expect(await verifyQuantumSignature(pub, pub.did, message, { ...signature, mlDsa65: tamper(signature.mlDsa65) }, options)).toBe(false)
      expect(await verifyQuantumIdentity({ ...pub, xWing: tamper(pub.xWing) }, pub.did, options)).toBe(false)
      const wire = await encryptQuantum(pub, pub.did, message, options)
      expect(await identity.decrypt(wire)).toEqual(message)
      await expect(identity.decrypt({ ...wire, suite: 'classical' })).rejects.toThrow()
      await expect(encryptQuantum({ ...pub, xWing: tamper(pub.xWing) }, pub.did, message, options)).rejects.toThrow()
    })

    it('snapshots the recovery seed and rejects unsupported backend names', async () => {
      const mutableSeed = new Uint8Array(seed)
      const pending = QuantumIdentity.fromSeed(mutableSeed, options)
      mutableSeed.fill(0)
      expect((await pending).publicIdentity.did).toBe(fixture.did)
      // @ts-expect-error Exercise invalid runtime input.
      await expect(QuantumIdentity.fromSeed(seed, { backend: 'classical' })).rejects.toThrow('Unsupported')
    })

    it.skipIf(!supports)('interoperates with the native backend in both directions', async () => {
      const native = await QuantumIdentity.fromSeed(seed)
      const portable = await QuantumIdentity.fromSeed(seed, options)
      const a = native.publicIdentity
      const b = portable.publicIdentity
      expect({ did: b.did, ed25519: b.ed25519, mlDsa65: b.mlDsa65, xWing: b.xWing })
        .toEqual({ did: a.did, ed25519: a.ed25519, mlDsa65: a.mlDsa65, xWing: a.xWing })
      expect(await verifyQuantumIdentity(a, a.did, options)).toBe(true)
      expect(await verifyQuantumIdentity(b, b.did)).toBe(true)
      expect(await verifyQuantumSignature(a, a.did, message, await native.sign(message), options)).toBe(true)
      expect(await verifyQuantumSignature(b, b.did, message, await portable.sign(message))).toBe(true)
      const nativeWire = await encryptQuantum(a, a.did, message)
      const portableWire = await encryptQuantum(b, b.did, message, options)
      expect(await portable.decrypt(nativeWire)).toEqual(message)
      expect(await native.decrypt(portableWire)).toEqual(message)
    })
  })


  it.skipIf(!supports)('requires a pinned DID and both signatures for identity binding and operations', async () => {
    const identity = await QuantumIdentity.fromSeed(seed)
    const pub = identity.publicIdentity
    const signature = await identity.sign(message)
    expect(await verifyQuantumIdentity(pub, pub.did)).toBe(true)
    expect(await verifyQuantumIdentity(pub, `${pub.did}x`)).toBe(false)
    expect(await verifyQuantumIdentity({ ...pub, xWing: tamper(pub.xWing) }, pub.did)).toBe(false)
    expect(await verifyQuantumIdentity({ ...pub, binding: { ...pub.binding, ed25519: tamper(pub.binding.ed25519) } }, pub.did)).toBe(false)
    expect(await verifyQuantumIdentity({ ...pub, binding: { ...pub.binding, mlDsa65: tamper(pub.binding.mlDsa65) } }, pub.did)).toBe(false)
    expect(await verifyQuantumSignature(pub, pub.did, message, signature)).toBe(true)
    expect(await verifyQuantumSignature(pub, pub.did, message, { ...signature, ed25519: tamper(signature.ed25519) })).toBe(false)
    expect(await verifyQuantumSignature(pub, pub.did, message, { ...signature, mlDsa65: tamper(signature.mlDsa65) })).toBe(false)
    expect(await verifyQuantumSignature(pub, pub.did, new Uint8Array([0]), signature)).toBe(false)
  })

  it.skipIf(!supports)('round-trips HPKE and rejects tampering, unbound keys, wrong recipients and downgrades', async () => {
    const recipient = await QuantumIdentity.fromSeed(seed)
    const other = await QuantumIdentity.fromSeed(new Uint8Array(64).fill(7))
    const pub = recipient.publicIdentity
    const wire = await encryptQuantum(pub, pub.did, message)
    expect(await recipient.decrypt(wire)).toEqual(message)
    await expect(other.decrypt(wire)).rejects.toThrow()
    await expect(recipient.decrypt({ ...wire, suite: 'classical' })).rejects.toThrow()
    await expect(recipient.decrypt({ ...wire, ciphertext: tamper(wire.ciphertext) })).rejects.toThrow()
    await expect(encryptQuantum({ ...pub, xWing: tamper(pub.xWing) }, pub.did, message)).rejects.toThrow()
  })

  it.skipIf(!supports)('snapshots the recipient before asynchronous verification', async () => {
    const recipient = await QuantumIdentity.fromSeed(seed)
    const pub = { ...recipient.publicIdentity }
    const pending = encryptQuantum(pub, pub.did, message)
    pub.xWing = tamper(pub.xWing)
    expect(await recipient.decrypt(await pending)).toEqual(message)
  })

  it.skipIf(!supports)('snapshots the recovery seed before asynchronous key derivation', async () => {
    const mutableSeed = new Uint8Array(seed)
    const pending = QuantumIdentity.fromSeed(mutableSeed)
    mutableSeed.fill(0)
    expect((await pending).publicIdentity.did).toBe(fixture.did)
  })
})
