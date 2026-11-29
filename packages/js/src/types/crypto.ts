export type JWK = {
  kty: string
  crv: string
  x: string
  y?: string
  use?: string
  alg?: string
  kid?: string
}

export type JWKValidationResult = {
  valid: boolean
  publicKeyHex?: string
  error?: string
}