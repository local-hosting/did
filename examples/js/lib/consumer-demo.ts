import {
  decryptWithSharedKey,
  encryptWithSharedKey,
  type SharedKeyCiphertext
} from '@local-hosting/did/crypto'
import { aliasFromDid, colorFromDid, nameFromDid } from '@local-hosting/did/display'
import { JWTUtils } from '@local-hosting/did/jwt'
import type { SigningPrincipal } from '@local-hosting/did/principal'

import { configureExampleDisplayRegistry } from './configure-example-display.ts'
import { DEMO_MNEMONIC_24, DEMO_MNEMONIC_GOLDEN_USER_DID } from './demo-golden-mnemonic.ts'
import { jwtSignerFromPrincipal, jwtVerifierFromPrincipal } from './jwt-from-principal.ts'
import {
  mnemonicWordCount,
  normalizeMnemonicPhrase,
  proveConsistentDidFromMnemonic
} from './mnemonic-principal.ts'

const SHARED_KEY_PLAINTEXT = 'did-examples-consumer-proof'

export type ConsumerDemoResult = {
  principal: SigningPrincipal
  mnemonic: string
  mnemonicWords: number
  didFromMnemonicA: string
  didFromMnemonicB: string
  bip39DidConsistent: boolean
  bip39GoldenDidMatch: boolean | null
  jwt: string
  jwtValid: boolean
  alias: string
  name: string
  color: string
  sharedKeyPlaintext: string
  sharedKeyCiphertext: SharedKeyCiphertext
  sharedKeyDecrypted: string
  sharedKeyRoundTripOk: boolean
}

/** Multi-line BIP39 consistency proof (two derives + optional golden vector). */
export function formatBip39Consistency(result: {
  mnemonicWords: number
  didFromMnemonicA: string
  didFromMnemonicB: string
  bip39DidConsistent: boolean
  bip39GoldenDidMatch: boolean | null
  goldenDid?: string
}): string {
  const lines = [
    `mnemonic: ${result.mnemonicWords} BIP39 words loaded`,
    `did (derive 1): ${result.didFromMnemonicA}`,
    `did (derive 2): ${result.didFromMnemonicB}`,
    `consistent: ${result.bip39DidConsistent ? 'ok' : 'mismatch'}`
  ]
  if (result.goldenDid) {
    lines.push(`golden vector: ${result.bip39GoldenDidMatch ? 'ok' : 'mismatch'}`)
    lines.push(`expected: ${result.goldenDid}`)
  }
  return lines.join('\n')
}

/** Multi-line summary for CLI and browser (plaintext → wire → decrypt). */
export function formatSharedKeyRoundTrip(result: {
  sharedKeyPlaintext: string
  sharedKeyCiphertext: SharedKeyCiphertext
  sharedKeyDecrypted: string
  sharedKeyRoundTripOk: boolean
}): string {
  const lines = [
    `plaintext: ${result.sharedKeyPlaintext}`,
    'encrypted (SharedKeyCiphertext):',
    JSON.stringify(result.sharedKeyCiphertext, null, 2),
    `decrypted: ${result.sharedKeyDecrypted}`,
    `round-trip: ${result.sharedKeyRoundTripOk ? 'ok' : 'mismatch'}`
  ]
  return lines.join('\n')
}

export function randomSeed32(): Uint8Array {
  const seed = new Uint8Array(32)
  crypto.getRandomValues(seed)
  return seed
}

export async function runConsumerDemo(options: {
  audience: string
  /** BIP39 English phrase; defaults to parity vector `alpha`. */
  mnemonic?: string
  /** When set, assert DID matches this golden `did:user:…` row. */
  goldenUserDid?: string
}): Promise<ConsumerDemoResult> {
  configureExampleDisplayRegistry()

  const mnemonic = normalizeMnemonicPhrase(options.mnemonic ?? DEMO_MNEMONIC_24)
  const { principal, didA, didB, consistent } = await proveConsistentDidFromMnemonic(mnemonic, 'user')
  const golden =
    options.goldenUserDid ??
    (mnemonic === normalizeMnemonicPhrase(DEMO_MNEMONIC_24) ? DEMO_MNEMONIC_GOLDEN_USER_DID : undefined)
  const bip39GoldenDidMatch =
    golden === undefined ? null : principal.did === golden

  const signer = jwtSignerFromPrincipal(principal)
  const verifier = jwtVerifierFromPrincipal(principal)

  const jwt = await JWTUtils.createJWT(
    {
      subject: principal.did,
      audience: options.audience,
      expiresIn: '1h',
      claims: { surface: options.audience }
    },
    signer
  )

  const verify = await JWTUtils.verifyJWT(jwt, verifier)

  const alias = aliasFromDid(principal.did)
  const name = nameFromDid(principal.did)
  const color = colorFromDid(principal.did)

  const dek = randomSeed32()
  const boxed = await encryptWithSharedKey(dek, SHARED_KEY_PLAINTEXT)
  const sharedKeyDecrypted = await decryptWithSharedKey(dek, boxed)
  const sharedKeyRoundTripOk = sharedKeyDecrypted === SHARED_KEY_PLAINTEXT

  return {
    principal,
    mnemonic,
    mnemonicWords: mnemonicWordCount(mnemonic),
    didFromMnemonicA: didA,
    didFromMnemonicB: didB,
    bip39DidConsistent: consistent,
    bip39GoldenDidMatch,
    jwt,
    jwtValid: verify.valid,
    alias,
    name,
    color,
    sharedKeyPlaintext: SHARED_KEY_PLAINTEXT,
    sharedKeyCiphertext: boxed,
    sharedKeyDecrypted,
    sharedKeyRoundTripOk
  }
}