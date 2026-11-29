import {
  decryptWithSharedKey,
  encryptWithSharedKey,
  type SharedKeyCiphertext
} from '@local-hosting/did/crypto'
import { aliasFromDid, colorFromDid, nameFromDid } from '@local-hosting/did/display'
import { JWTUtils } from '@local-hosting/did/jwt'
import type { SigningPrincipal } from '@local-hosting/did/principal'
import { createSigningPrincipalFromSeed } from '@local-hosting/did/principal'

import { configureExampleDisplayRegistry } from './configure-example-display.ts'
import { jwtSignerFromPrincipal, jwtVerifierFromPrincipal } from './jwt-from-principal.ts'

const SHARED_KEY_PLAINTEXT = 'did-examples-consumer-proof'

export type ConsumerDemoResult = {
  principal: SigningPrincipal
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
  seed?: Uint8Array
}): Promise<ConsumerDemoResult> {
  configureExampleDisplayRegistry()

  const seed = options.seed ?? randomSeed32()
  const principal = await createSigningPrincipalFromSeed(seed, 'user')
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