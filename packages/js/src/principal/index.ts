export {
  createSigningPrincipalFromKeys,
  createSigningPrincipalFromSeed,
  entitySigningDidFromPublicKey
} from './signing-principal.js'
export type { SigningPrincipal } from '../types/identity.js'

/** Signing boundary for implementations that do not expose private keys. */
export interface Signer<PublicIdentity, Signature, Algorithm extends string = string> {
  readonly algorithm: Algorithm
  readonly publicIdentity: PublicIdentity
  sign(message: Uint8Array): Promise<Signature>
}
