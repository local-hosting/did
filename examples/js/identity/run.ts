import { randomBytes } from 'node:crypto'
import { createSigningPrincipalFromSeed } from '@local-hosting/did/principal'
import { JWTUtils } from '@local-hosting/did/jwt'

import { jwtSignerFromPrincipal, jwtVerifierFromPrincipal } from '../lib/jwt-from-principal.ts'

export async function runIdentityDemo(): Promise<{ did: string; jwtValid: boolean }> {
  const seed = randomBytes(32)
  const principal = await createSigningPrincipalFromSeed(seed, 'user')
  const signer = jwtSignerFromPrincipal(principal)
  const verifier = jwtVerifierFromPrincipal(principal)

  const jwt = await JWTUtils.createJWT(
    {
      subject: principal.did,
      audience: 'did-examples',
      expiresIn: '1h',
      claims: { demo: true }
    },
    signer
  )

  const result = await JWTUtils.verifyJWT(jwt, verifier)

  console.log('--- @local-hosting/did identity example ---')
  console.log('did:', principal.did)
  console.log('jwt:', jwt.slice(0, 48) + '…')
  console.log('verify:', result.valid ? 'ok' : result.error)

  if (!result.valid) {
    throw new Error(result.error ?? 'JWT verification failed')
  }

  return { did: principal.did, jwtValid: result.valid }
}

runIdentityDemo().catch(err => {
  console.error(err)
  process.exit(1)
})