export { DID_JWT_KEY_FRAGMENT } from './constants.js'
export { JWTUtils, clearVerifyCache, peekJwtVerificationCache, CHALLENGE_SIGNING_PREFIX } from './jwt-utils.js'
export type {
  JWTOptions,
  JWTVerificationResult,
  JWTVerifyOptions,
  JWTSigner,
  JWTVerifier
} from '../types/jwt.js'

/** JWT `aud` must be a non-empty string in this profile (documented). */
export const JWT_AUD_STRING_ONLY = true