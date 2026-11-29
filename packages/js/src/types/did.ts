/** Entity-scoped signing DID (`did:<app-method>:z…`). */
export type DIDSigningString = `did:${string}:${string}`

export type DIDKeyString = `did:key:${string}`

export type DIDJWKString = `did:jwk:${string}`

export type DIDValidationResult = {
  valid: boolean
  did: string
  error?: string
}