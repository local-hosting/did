export type JWTOptions = {
  subject: string
  audience: string
  expiresIn: string | number
  claims?: Record<string, unknown>
}

export type JWTVerificationResult = {
  valid: boolean
  payload?: Record<string, unknown>
  error?: string
  issuer?: string
  header?: Record<string, unknown>
  signature?: string
}

/** Optional binding checks after signature verification. */
export type JWTVerifyOptions = {
  /** When set, `payload.aud` must equal this value. */
  audience?: string
  /** When set, `payload.sub` must equal this value. */
  subject?: string
}

export type JWTSigner = {
  getIssuer(): string
  signMessageForJwtWireFormat(message: Buffer): Promise<string>
  sign?(message: Buffer): Promise<string>
}

export type JWTVerifier = {
  verify(signature: Buffer, message: Buffer): Promise<boolean>
}