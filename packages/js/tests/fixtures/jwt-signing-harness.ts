import { Buffer } from 'node:buffer'
import { mnemonicToSeed } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import vectors from '../../../../vectors/crypto-parity.vectors.json' with { type: 'json' }
import { PrivateKey, PublicKey, deriveSigningPrivateKeyFromSeed } from '../../src/crypto/keys.js'
import { addMulticodecPrefix } from '../../src/crypto/multicodec.js'
import {
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey
} from '../../src/methods/entity-signing/entity-signing-did.js'
import type { JWTSigner, JWTVerifier } from '../../src/types/jwt.js'
import {
  configureCryptoParityWireProfile,
  signingKeyHkdfSaltFromParityVectors
} from './crypto-parity-wire-profile.js'

const hkdfSalt = { salt: signingKeyHkdfSaltFromParityVectors() }

let wireConfigured = false

function ensureParityWireProfile(): void {
  if (wireConfigured) return
  configureCryptoParityWireProfile()
  wireConfigured = true
}

export type ParityJwtIdentity = {
  id: string
  mnemonic: string
  did: string
  privateKey: PrivateKey
  publicKey: PublicKey
  signer: JWTSigner
  verifier: JWTVerifier
}

function entityKindFromDid(did: string): string {
  const match = /^did:([^:]+):/.exec(did)
  if (!match?.[1]) {
    throw new Error(`parity harness: cannot parse entity kind from ${did}`)
  }
  return match[1]
}

async function keysAndDidFromMnemonic(mnemonic: string, role: string): Promise<Omit<ParityJwtIdentity, 'signer' | 'verifier' | 'role' | 'mnemonic'>> {
  const seed = Buffer.from(await mnemonicToSeed(mnemonic, '', wordlist))
  const privateKeyBuffer = deriveSigningPrivateKeyFromSeed(seed, role, hkdfSalt)
  const privateKey = new PrivateKey(privateKeyBuffer)
  const publicKey = await privateKey.toPublicKey()
  const multibase = multibaseKeyIdFromPublicKey(publicKey, addMulticodecPrefix)
  const did = formatEntityDidUri(role, multibase)
  return { did, privateKey, publicKey }
}

export function jwtSignerFromKeys(did: string, privateKey: PrivateKey): JWTSigner {
  return {
    getIssuer: () => did,
    signMessageForJwtWireFormat: message => privateKey.signMessageForJwtWireFormat(message)
  }
}

export function jwtVerifierFromPublicKey(publicKey: PublicKey): JWTVerifier {
  return {
    verify: async (signature, message) => publicKey.verifyMessage(signature, message)
  }
}

export async function loadParityJwtIdentity(identityId: string): Promise<ParityJwtIdentity> {
  ensureParityWireProfile()
  const row = vectors.identities.find(i => i.id === identityId)
  if (!row) {
    throw new Error(`parity vectors: no identity for id ${identityId}`)
  }
  const entityKind = entityKindFromDid(row.did)
  const { did, privateKey, publicKey } = await keysAndDidFromMnemonic(row.mnemonic, entityKind)
  if (did !== row.did) {
    throw new Error(`parity harness: derived DID mismatch for ${identityId}`)
  }
  return {
    id: identityId,
    mnemonic: row.mnemonic,
    did,
    privateKey,
    publicKey,
    signer: jwtSignerFromKeys(did, privateKey),
    verifier: jwtVerifierFromPublicKey(publicKey)
  }
}