import { Aes256Gcm, CipherSuite, HkdfSha256 } from '@hpke/core'
import { XWing } from '@hpke/hybridkem-x-wing'
import { ed25519 } from '@noble/curves/ed25519.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { base58, base64urlnopad as base64url } from '@scure/base'
import { createError } from '../error.js'
import { concatBytes, utf8Encode } from '../platform/bytes.js'
import type { Signer } from '../principal/index.js'

const salt = utf8Encode('did.experimental.quantum.v1')
const didDomain = utf8Encode('did.experimental.quantum.v1.identity\0')
const bindingDomain = utf8Encode('did.experimental.quantum.v1.binding\0')
const signatureDomain = utf8Encode('did.experimental.quantum.v1.signature\0')
const hpkeInfo = utf8Encode('did.experimental.quantum.v1.hpke')
const suiteId = 'xwing-hkdf-sha256-aes256gcm-v1'
const edPrefix = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20])
const kem = new XWing()
const suite = new CipherSuite({ kem, kdf: new HkdfSha256(), aead: new Aes256Gcm() })

type ModernSubtleCrypto = SubtleCrypto & {
  getPublicKey(key: CryptoKey, usages: KeyUsage[]): Promise<CryptoKey>
  importKey(format: 'raw-seed' | 'raw-public', keyData: BufferSource, algorithm: string,
    extractable: boolean, usages: KeyUsage[]): Promise<CryptoKey>
  exportKey(format: 'raw-public', key: CryptoKey): Promise<ArrayBuffer>
}

export type QuantumSignature = { readonly ed25519: string; readonly mlDsa65: string }
export type QuantumPublicIdentity = {
  readonly did: string
  readonly ed25519: string
  readonly mlDsa65: string
  readonly xWing: string
  readonly binding: QuantumSignature
}
export type QuantumCiphertext = { suite: string; recipient: string; enc: string; ciphertext: string }
export type QuantumBackend = 'native' | 'portable'
export type QuantumOptions = { readonly backend?: QuantumBackend }
export const quantumSignatureAlgorithm = 'ed25519+ml-dsa-65-v1' as const
export type QuantumSigner = Signer<QuantumPublicIdentity, QuantumSignature, typeof quantumSignatureAlgorithm>

export function parseQuantumSignature(value: unknown): QuantumSignature {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw createError('QUANTUM_FORMAT', 'Invalid quantum signature')
  }
  const signature = value as Record<string, unknown>
  if (typeof signature.ed25519 !== 'string' || typeof signature.mlDsa65 !== 'string') {
    throw createError('QUANTUM_FORMAT', 'Invalid quantum signature')
  }
  return { ed25519: signature.ed25519, mlDsa65: signature.mlDsa65 }
}

/** Parse a public identity supplied as untrusted JSON; cryptographic verification is still required. */
export function parseQuantumPublicIdentity(value: unknown): QuantumPublicIdentity {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw createError('QUANTUM_FORMAT', 'Expected a public identity')
  }
  const identity = value as Record<string, unknown>
  if (typeof identity.did !== 'string' || typeof identity.ed25519 !== 'string' ||
      typeof identity.mlDsa65 !== 'string' || typeof identity.xWing !== 'string') {
    throw createError('QUANTUM_FORMAT', 'Invalid public identity')
  }
  return {
    did: identity.did, ed25519: identity.ed25519, mlDsa65: identity.mlDsa65,
    xWing: identity.xWing, binding: parseQuantumSignature(identity.binding)
  }
}

type SigningKeys =
  | { readonly backend: 'native'; readonly ed: CryptoKey; readonly dsa: CryptoKey }
  | { readonly backend: 'portable'; readonly ed: CryptoKey; readonly dsa: Uint8Array }

function backendFromOptions(options?: QuantumOptions): QuantumBackend {
  const backend = options?.backend ?? 'native'
  if (backend !== 'native' && backend !== 'portable') {
    throw createError('QUANTUM_UNSUPPORTED', 'Unsupported quantum cryptography backend')
  }
  return backend
}

function modernSubtle(): ModernSubtleCrypto {
  const subtle = globalThis.crypto.subtle as ModernSubtleCrypto
  if (typeof subtle.getPublicKey !== 'function') {
    throw createError('QUANTUM_UNSUPPORTED', 'Native WebCrypto ML-DSA support is required')
  }
  return subtle
}

function decode(value: string, size: number, label: string): Uint8Array {
  if (typeof value !== 'string' || value.length > Math.ceil(size * 4 / 3)) {
    throw createError('QUANTUM_FORMAT', `Invalid ${label}`)
  }
  const decoded = base64url.decode(value)
  if (decoded.length !== size || base64url.encode(decoded) !== value) {
    throw createError('QUANTUM_FORMAT', `Invalid ${label}`)
  }
  return decoded
}

function identityDid(ed: Uint8Array, dsa: Uint8Array): string {
  return `did:quant:z${base58.encode(sha256(concatBytes(didDomain, ed, dsa)))}`
}

function bindingMessage(did: string, xWing: Uint8Array): Uint8Array {
  return concatBytes(bindingDomain, utf8Encode(did), xWing)
}

function snapshot(identity: QuantumPublicIdentity): QuantumPublicIdentity {
  return {
    did: identity.did, ed25519: identity.ed25519, mlDsa65: identity.mlDsa65,
    xWing: identity.xWing, binding: { ...identity.binding }
  }
}

async function signBoth(keys: SigningKeys, message: Uint8Array): Promise<QuantumSignature> {
  const subtle = globalThis.crypto.subtle
  const data = message as BufferSource
  const [a, b] = await Promise.all([
    subtle.sign('Ed25519', keys.ed, data),
    keys.backend === 'native'
      ? subtle.sign('ML-DSA-65', keys.dsa, data)
      : Promise.resolve(ml_dsa65.sign(message, keys.dsa))
  ])
  return { ed25519: base64url.encode(new Uint8Array(a)), mlDsa65: base64url.encode(new Uint8Array(b)) }
}

async function verifyBoth(
  ed: Uint8Array, dsa: Uint8Array, message: Uint8Array, signature: QuantumSignature,
  backend: QuantumBackend
): Promise<boolean> {
  const subtle = globalThis.crypto.subtle
  const a = decode(signature.ed25519, 64, 'Ed25519 signature')
  const b = decode(signature.mlDsa65, 3309, 'ML-DSA-65 signature')
  const edKey = await subtle.importKey('raw', ed as BufferSource, 'Ed25519', false, ['verify'])
  const edValid = await subtle.verify('Ed25519', edKey, a as BufferSource, message as BufferSource)
  let dsaValid: boolean
  if (backend === 'native') {
    const dsaKey = await modernSubtle().importKey('raw-public', dsa as BufferSource, 'ML-DSA-65', false, ['verify'])
    dsaValid = await subtle.verify('ML-DSA-65', dsaKey, b as BufferSource, message as BufferSource)
  } else {
    dsaValid = ml_dsa65.verify(b, message, dsa)
  }
  return edValid && dsaValid
}

/** Verify the self-certifying DID and both signatures before trusting the encryption key. */
export async function verifyQuantumIdentity(
  identity: QuantumPublicIdentity, expectedDid: string, options?: QuantumOptions
): Promise<boolean> {
  const backend = backendFromOptions(options)
  const ed = decode(identity.ed25519, 32, 'Ed25519 public key')
  const dsa = decode(identity.mlDsa65, 1952, 'ML-DSA-65 public key')
  const kem = decode(identity.xWing, 1216, 'X-Wing public key')
  if (identity.did !== expectedDid || identityDid(ed, dsa) !== expectedDid) return false
  return verifyBoth(ed, dsa, bindingMessage(expectedDid, kem), identity.binding, backend)
}

export async function verifyQuantumSignature(
  identity: QuantumPublicIdentity, expectedDid: string, message: Uint8Array, signature: QuantumSignature,
  options?: QuantumOptions
): Promise<boolean> {
  identity = snapshot(identity)
  message = new Uint8Array(message)
  signature = { ...signature }
  const backend = backendFromOptions(options)
  if (!await verifyQuantumIdentity(identity, expectedDid, { backend })) return false
  return verifyBoth(
    decode(identity.ed25519, 32, 'Ed25519 public key'),
    decode(identity.mlDsa65, 1952, 'ML-DSA-65 public key'),
    concatBytes(signatureDomain, message),
    signature, backend
  )
}

/** Experimental identity; do not use until this profile and its implementations receive security review. */
export class QuantumIdentity implements QuantumSigner {
  readonly algorithm = quantumSignatureAlgorithm
  readonly publicIdentity: QuantumPublicIdentity
  #signingKeys: SigningKeys
  #kemSeed: Uint8Array

  private constructor(identity: QuantumPublicIdentity, signingKeys: SigningKeys, kemSeed: Uint8Array) {
    this.publicIdentity = Object.freeze({ ...identity, binding: Object.freeze({ ...identity.binding }) })
    this.#signingKeys = signingKeys
    this.#kemSeed = kemSeed
  }

  static async fromSeed(seed: Uint8Array, options?: QuantumOptions): Promise<QuantumIdentity> {
    if (seed.length !== 64) throw createError('QUANTUM_SEED', 'Expected a 64-byte BIP-39 seed')
    seed = new Uint8Array(seed)
    const backend = backendFromOptions(options)
    const derive = (label: string) => hkdf(sha256, seed, salt, utf8Encode(label), 32)
    const subtle = globalThis.crypto.subtle
    const edSeed = derive('ed25519')
    const ed = await subtle.importKey('pkcs8', concatBytes(edPrefix, edSeed) as BufferSource, 'Ed25519', false, ['sign'])
    const dsaSeed = derive('ml-dsa-65')
    const kemSeed = derive('xwing')
    let signingKeys: SigningKeys
    let edPublic: Uint8Array
    let dsaPublic: Uint8Array
    let kemPublic: Uint8Array
    if (backend === 'native') {
      const native = modernSubtle()
      const dsa = await native.importKey('raw-seed', dsaSeed as BufferSource, 'ML-DSA-65', false, ['sign'])
      const nativeKem = await native.importKey('raw-seed', kemSeed as BufferSource, 'MLKEM768-X25519', false, ['decapsulateBits' as KeyUsage])
      edPublic = new Uint8Array(await native.exportKey('raw', await native.getPublicKey(ed, ['verify'])))
      dsaPublic = new Uint8Array(await native.exportKey('raw-public', await native.getPublicKey(dsa, ['verify'])))
      kemPublic = new Uint8Array(await native.exportKey('raw-public', await native.getPublicKey(nativeKem, ['encapsulateBits' as KeyUsage])))
      signingKeys = { backend, ed, dsa }
    } else {
      const dsa = ml_dsa65.keygen(dsaSeed)
      const xWing = await kem.generateKeyPairDerand(kemSeed)
      edPublic = ed25519.getPublicKey(edSeed)
      dsaPublic = dsa.publicKey
      kemPublic = new Uint8Array(await kem.serializePublicKey(xWing.publicKey))
      signingKeys = { backend, ed, dsa: dsa.secretKey }
    }
    const did = identityDid(edPublic, dsaPublic)
    const binding = await signBoth(signingKeys, bindingMessage(did, kemPublic))
    return new QuantumIdentity({
      did, ed25519: base64url.encode(edPublic), mlDsa65: base64url.encode(dsaPublic),
      xWing: base64url.encode(kemPublic), binding
    }, signingKeys, kemSeed)
  }

  async sign(message: Uint8Array): Promise<QuantumSignature> {
    return signBoth(this.#signingKeys, concatBytes(signatureDomain, message))
  }

  async decrypt(envelope: QuantumCiphertext): Promise<Uint8Array> {
    const { suite: cipherSuite, recipient: recipientDid, enc: encodedEnc, ciphertext: encodedCiphertext } = envelope
    if (cipherSuite !== suiteId || recipientDid !== this.publicIdentity.did) {
      throw createError('QUANTUM_SUITE', 'Unsupported suite or recipient')
    }
    const enc = decode(encodedEnc, 1120, 'encapsulation')
    const ciphertext = base64url.decode(encodedCiphertext)
    if (ciphertext.length < 16 || base64url.encode(ciphertext) !== encodedCiphertext) {
      throw createError('QUANTUM_FORMAT', 'Invalid ciphertext')
    }
    const recipientKey = await suite.kem.deserializePrivateKey(this.#kemSeed)
    const recipient = await suite.createRecipientContext({ recipientKey, enc, info: hpkeInfo })
    return new Uint8Array(await recipient.open(ciphertext, utf8Encode(recipientDid)))
  }
}

/** Anonymous HPKE encryption; sender authentication must be provided separately. */
export async function encryptQuantum(
  identity: QuantumPublicIdentity, expectedDid: string, plaintext: Uint8Array, options?: QuantumOptions
): Promise<QuantumCiphertext> {
  identity = snapshot(identity)
  plaintext = new Uint8Array(plaintext)
  if (!await verifyQuantumIdentity(identity, expectedDid, options)) {
    throw createError('QUANTUM_IDENTITY', 'Identity or encryption-key binding is invalid')
  }
  const key = await suite.kem.deserializePublicKey(decode(identity.xWing, 1216, 'X-Wing public key'))
  const sender = await suite.createSenderContext({ recipientPublicKey: key, info: hpkeInfo })
  const ciphertext = await sender.seal(plaintext, utf8Encode(expectedDid))
  return {
    suite: suiteId, recipient: expectedDid,
    enc: base64url.encode(new Uint8Array(sender.enc)),
    ciphertext: base64url.encode(new Uint8Array(ciphertext))
  }
}
