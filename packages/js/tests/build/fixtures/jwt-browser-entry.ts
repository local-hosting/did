/** Minimal JWT import surface browser apps use from @local-hosting/did/jwt. */
import { JWTUtils } from '../../../dist/jwt/jwt-utils.js'

export function smokeJwtUtils(): string {
  return typeof JWTUtils.parseJWT === 'function' && typeof JWTUtils.createJWT === 'function'
    ? 'ok'
    : 'missing'
}