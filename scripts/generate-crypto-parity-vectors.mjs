#!/usr/bin/env node
/**
 * Regenerate cross-SDK crypto parity goldens for `vectors/` and Swift test resources.
 * Uses package-default vendor-neutral wire domains (see wireDomains in output).
 * Mnemonic goldens: default identity.* HKDF salt + registry info — wireDomains.signingKeyHkdfSalt is the ECDH/signing wire profile label, not the mnemonic derivation path.
 *
 * Run: `yarn build && node scripts/generate-crypto-parity-vectors.mjs`
 */
import { copyFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Buffer } from 'buffer'
import { mnemonicToSeed } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const dist = join(repoRoot, 'packages/js/dist')

const { PrivateKey, PublicKey, buildEcdhAesGcmWireBase64, deriveSigningPrivateKeyFromSeed } =
  await import(join(dist, 'crypto/keys.js'))
const { configureEcdhWireDomains } = await import(join(dist, 'crypto/ecdh-wire-domains.js'))
const { addMulticodecPrefix } = await import(join(dist, 'crypto/multicodec.js'))
const {
  configureEntitySigningRegistry,
  createEntitySigningRegistry
} = await import(join(dist, 'methods/entity-signing/registry.js'))
const {
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey,
  parseEntitySigningDid
} = await import(join(dist, 'methods/entity-signing/entity-signing-did.js'))
const { extractPublicKeyForAuth } = await import(join(dist, 'resolve/verify-via-vm.js'))

const WIRE_DOMAINS = {
  signingKeyHkdfSalt: 'identity.bip39-to-secp256k1-signing.hkdf-salt.v1',
  ecdhAesGcmHkdfSalt: 'identity-ecdh-aesgcm-v1',
  entityMethods: ['user', 'agent', 'host', 'worker', 'org', 'resource'],
  methodAliases: { server: 'host', bot: 'agent' },
  bareBase58StorageMethods: ['resource'],
  entitySigningHkdfInfoV1: {
    user: 'identity.signing.v1.user',
    agent: 'identity.signing.v1.agent',
    host: 'identity.signing.v1.host',
    worker: 'identity.signing.v1.worker',
    org: 'identity.signing.v1.org',
    resource: 'identity.signing.v1.resource'
  }
}

const hkdfSalt = { salt: WIRE_DOMAINS.signingKeyHkdfSalt }

configureEntitySigningRegistry(
  createEntitySigningRegistry({
    methods: WIRE_DOMAINS.entityMethods,
    methodAliases: WIRE_DOMAINS.methodAliases,
    bareBase58StorageMethods: WIRE_DOMAINS.bareBase58StorageMethods,
    hkdfInfoV1: WIRE_DOMAINS.entitySigningHkdfInfoV1
  })
)
configureEcdhWireDomains(WIRE_DOMAINS.ecdhAesGcmHkdfSalt)

const MNEMONICS = {
  alpha:
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art',
  beta: 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote',
  gamma:
    'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor advance woman',
  delta:
    'audit journey sense bulk valley maple destroy tiger audit journey sense bulk valley maple destroy tiger audit journey sense bulk valley maple destroy vibrant'
}

const LEDGER_SAMPLE_Z = 'z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH'

const MESSAGES = [
  { id: 'empty', text: '' },
  { id: 'ascii-short', text: 'hi' },
  { id: 'exactly-32-bytes', text: 'x'.repeat(32) },
  { id: 'thirty-three-bytes', text: 'x'.repeat(33) },
  { id: 'one-twenty-eight-bytes', text: 'x'.repeat(128) },
  { id: 'one-kilobyte', text: 'x'.repeat(1024) },
  { id: 'utf8-multibyte', text: 'café ☕ naïve' },
  {
    id: 'ledger-signing-like',
    text: `LEDGER_V1\x00did:resource:${LEDGER_SAMPLE_Z}\x001\x00Genesis\x00`
  }
]

const PARITY_EPHEMERAL_PRIVATE_KEY_HEX =
  '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
const PARITY_AES_GCM_NONCE_HEX = '000102030405060708090a0b'

const ENCRYPT_MESSAGES = [
  { id: 'empty', text: '' },
  { id: 'ascii-short', text: 'hi' },
  { id: 'utf8-multibyte', text: 'café ☕ naïve' },
  {
    id: 'ledger-signing-like',
    text: `LEDGER_V1\x00did:resource:${LEDGER_SAMPLE_Z}\x001\x00Genesis\x00`
  }
]

async function keysFromMnemonic(mnemonic) {
  const seed = Buffer.from(await mnemonicToSeed(mnemonic, '', wordlist))
  const privateKeyBuffer = deriveSigningPrivateKeyFromSeed(seed, 'user', hkdfSalt)
  const privateKey = new PrivateKey(privateKeyBuffer)
  const publicKey = await privateKey.toPublicKey()
  return { privateKey, publicKey }
}

function signingDidFromPublicKey(publicKey) {
  const multibase = multibaseKeyIdFromPublicKey(publicKey, addMulticodecPrefix)
  return formatEntityDidUri('user', multibase)
}

const identities = []
const signs = []
const verifyHappy = []
const verifyReject = []
const didParse = []
const encrypt = []

for (const [id, mnemonic] of Object.entries(MNEMONICS)) {
  const { privateKey, publicKey } = await keysFromMnemonic(mnemonic)
  const did = signingDidFromPublicKey(publicKey)
  const extractedHex = extractPublicKeyForAuth(did).toHex()
  identities.push({
    id,
    mnemonic,
    privateKeyHex: privateKey.toHex(),
    publicKeyHex: publicKey.toHex(),
    publicKeyCompressedHex: extractedHex,
    did
  })
}

const signer = identities.find(i => i.id === 'alpha')
const signerPriv = new PrivateKey(Buffer.from(signer.privateKeyHex, 'hex'))
const signerPub = new PublicKey(Buffer.from(signer.publicKeyHex, 'hex'))

for (const m of MESSAGES) {
  const msgBuf = Buffer.from(m.text, 'utf8')
  const sigHex = await signerPriv.signMessage(msgBuf)
  const row = {
    id: `sign-${m.id}`,
    identityId: signer.id,
    messageId: m.id,
    messageUtf8Hex: msgBuf.toString('hex'),
    signatureHex: sigHex
  }
  signs.push(row)
  verifyHappy.push(row)
  const ok = await signerPub.verifyMessage(sigHex, msgBuf)
  if (!ok) throw new Error(`Self-verify failed for ${m.id}`)
}

{
  const base = signs.find(s => s.id === 'sign-ascii-short')
  const sig = base.signatureHex
  verifyReject.push({
    id: 'reject-short-sig',
    reason: 'signature < 64 bytes (63 bytes hex=126)',
    identityId: signer.id,
    messageUtf8Hex: base.messageUtf8Hex,
    signatureHex: sig.slice(0, 126)
  })
  verifyReject.push({
    id: 'reject-long-sig',
    reason: 'signature > 64 bytes (65 bytes, extra 00 appended — e.g. recoverable-sig shape)',
    identityId: signer.id,
    messageUtf8Hex: base.messageUtf8Hex,
    signatureHex: `${sig}00`
  })
  verifyReject.push({
    id: 'reject-32-byte-sig',
    reason: 'signature is 32 bytes (half-length)',
    identityId: signer.id,
    messageUtf8Hex: base.messageUtf8Hex,
    signatureHex: sig.slice(0, 64)
  })
  const tamperedLastByte = (parseInt(sig.slice(-2), 16) ^ 0xff).toString(16).padStart(2, '0')
  verifyReject.push({
    id: 'reject-tampered-sig',
    reason: 'last byte of signature flipped',
    identityId: signer.id,
    messageUtf8Hex: base.messageUtf8Hex,
    signatureHex: sig.slice(0, -2) + tamperedLastByte
  })
  verifyReject.push({
    id: 'reject-tampered-message',
    reason: 'signature was for "hi", verifying against "hj"',
    identityId: signer.id,
    messageUtf8Hex: Buffer.from('hj', 'utf8').toString('hex'),
    signatureHex: sig
  })
  for (const r of verifyReject) {
    const verifyMsg = Buffer.from(r.messageUtf8Hex, 'hex')
    const ok = await signerPub.verifyMessage(r.signatureHex, verifyMsg).catch(() => false)
    if (ok) throw new Error(`Reject-vector ${r.id} unexpectedly verified true`)
  }
}

for (const id of identities) {
  didParse.push({
    id: `ok-${id.id}`,
    did: id.did,
    expect: 'ok',
    expectedPublicKeyHex: id.publicKeyCompressedHex
  })
}
didParse.push(
  {
    id: 'reject-ed25519',
    did: 'did:user:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
    expect: 'reject'
  },
  { id: 'reject-empty', did: 'did:user:', expect: 'reject' },
  { id: 'reject-bad-multibase', did: 'did:user:z!not-a-real-key', expect: 'reject' }
)

for (const row of didParse) {
  if (row.expect === 'ok') {
    if (!parseEntitySigningDid(row.did)) throw new Error(`didParse ${row.id} expected ok parse`)
    const hex = extractPublicKeyForAuth(row.did).toHex()
    if (hex !== row.expectedPublicKeyHex) throw new Error(`didParse ${row.id}: pubkey mismatch`)
  } else {
    try {
      extractPublicKeyForAuth(row.did)
      throw new Error(`didParse ${row.id} expected reject`)
    } catch {
      /* expected */
    }
  }
}

const ephemeralPrivateKey = Buffer.from(PARITY_EPHEMERAL_PRIVATE_KEY_HEX, 'hex')
const parityNonce = Buffer.from(PARITY_AES_GCM_NONCE_HEX, 'hex')
const sender = identities.find(i => i.id === 'alpha')
const recipient = identities.find(i => i.id === 'beta')

for (const m of ENCRYPT_MESSAGES) {
  const msgBuf = Buffer.from(m.text, 'utf8')
  const recipientPub = new PublicKey(Buffer.from(recipient.publicKeyHex, 'hex'))
  const wireBase64 = await buildEcdhAesGcmWireBase64(
    msgBuf,
    recipientPub,
    Uint8Array.from(ephemeralPrivateKey),
    Uint8Array.from(parityNonce)
  )
  encrypt.push({
    id: `encrypt-alpha-to-beta-${m.id}`,
    senderIdentityId: sender.id,
    recipientIdentityId: recipient.id,
    messageId: m.id,
    plaintextUtf8Hex: msgBuf.toString('hex'),
    ephemeralPrivateKeyHex: PARITY_EPHEMERAL_PRIVATE_KEY_HEX,
    nonceHex: PARITY_AES_GCM_NONCE_HEX,
    wireBase64
  })
  const roundTrip = await new PrivateKey(Buffer.from(recipient.privateKeyHex, 'hex')).decrypt(wireBase64)
  if (roundTrip !== m.text) throw new Error(`Encrypt round-trip failed for ${m.id}`)
}

{
  const m = ENCRYPT_MESSAGES.find(x => x.id === 'ascii-short')
  const msgBuf = Buffer.from(m.text, 'utf8')
  const recipientPub = new PublicKey(Buffer.from(sender.publicKeyHex, 'hex'))
  const wireBase64 = await buildEcdhAesGcmWireBase64(
    msgBuf,
    recipientPub,
    Uint8Array.from(ephemeralPrivateKey),
    Uint8Array.from(parityNonce)
  )
  encrypt.push({
    id: 'encrypt-beta-to-alpha-ascii-short',
    senderIdentityId: recipient.id,
    recipientIdentityId: sender.id,
    messageId: m.id,
    plaintextUtf8Hex: msgBuf.toString('hex'),
    ephemeralPrivateKeyHex: PARITY_EPHEMERAL_PRIVATE_KEY_HEX,
    nonceHex: PARITY_AES_GCM_NONCE_HEX,
    wireBase64
  })
}

const doc = {
  schema: 'identity-crypto-parity-v1',
  comment:
    'Golden vectors for secp256k1 sign/verify, entity-signing DID parsing, and ECDH+AES-GCM encrypt/decrypt. Regenerate via `yarn generate:vectors`. Sign: RFC 6979. Encrypt: fixed ephemeral+nonce in each encrypt row. wireDomains uses package-default identity.* wire strings.',
  curve: 'secp256k1',
  hash: 'sha256',
  options: { prehash: true, lowS: true, extraEntropy: false },
  wireDomains: WIRE_DOMAINS,
  identities,
  sign: signs,
  verifyHappy,
  verifyReject,
  didParse,
  encrypt
}

const vectorsPath = join(repoRoot, 'vectors/crypto-parity.vectors.json')
const swiftPath = join(repoRoot, 'packages/swift/Tests/DIDTests/Resources/crypto-parity.vectors.json')

writeFileSync(vectorsPath, `${JSON.stringify(doc, null, 2)}\n`)
copyFileSync(vectorsPath, swiftPath)
copyFileSync(
  join(repoRoot, 'vectors/quantum-experimental.vectors.json'),
  join(repoRoot, 'packages/swift/Tests/DIDTests/Resources/quantum-experimental.vectors.json')
)

console.log(`Wrote ${vectorsPath}`)
console.log(`Copied ${swiftPath}`)
console.log(`  identities:   ${identities.length}`)
console.log(`  sign:         ${signs.length}`)
console.log(`  verifyHappy:  ${verifyHappy.length}`)
console.log(`  verifyReject: ${verifyReject.length}`)
console.log(`  didParse:     ${didParse.length}`)
console.log(`  encrypt:      ${encrypt.length}`)