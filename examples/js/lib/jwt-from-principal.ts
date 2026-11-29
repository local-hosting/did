import type { SigningPrincipal } from '@local-hosting/did/principal'
import type { JWTSigner, JWTVerifier } from '@local-hosting/did/jwt'

export function jwtSignerFromPrincipal(principal: SigningPrincipal): JWTSigner {
  return {
    getIssuer: () => principal.did,
    signMessageForJwtWireFormat: message => principal.privateKey.signMessageForJwtWireFormat(message)
  }
}

export function jwtVerifierFromPrincipal(principal: SigningPrincipal): JWTVerifier {
  return {
    verify: async (signature, message) => principal.publicKey.verifyMessage(signature, message)
  }
}