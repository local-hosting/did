/** Minimal import surface browser apps use from @local-hosting/did/crypto. */
import { PrivateKey } from '../../../dist/crypto/keys.js'

export function smokePrivateKeyClass(): string {
  return typeof PrivateKey === 'function' ? 'ok' : 'missing'
}