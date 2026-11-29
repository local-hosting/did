import type { PrivateKey, PublicKey } from '../crypto/keys.js'
import type { EntityKind } from './alias.js'

export type SigningPrincipal = {
  readonly kind: EntityKind
  readonly did: string
  readonly publicKey: PublicKey
  readonly privateKey: PrivateKey
}