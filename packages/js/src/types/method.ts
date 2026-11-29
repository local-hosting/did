/** DID Core JSON representation (subset used by this library). */
export interface VerificationMethod {
  id: string
  type: string
  controller: string
  publicKeyJwk?: Record<string, string>
  publicKeyMultibase?: string
}

export interface DidDocument {
  '@context'?: string | string[]
  id: string
  controller?: string | string[]
  verificationMethod?: VerificationMethod[]
  authentication?: Array<string | VerificationMethod>
  assertionMethod?: Array<string | VerificationMethod>
  keyAgreement?: Array<string | VerificationMethod>
}

export interface DidResolutionMetadata {
  contentType?: string
  error?: string
  errorMessage?: string
}

export interface DidDocumentMetadata {
  created?: string
  updated?: string
}

export interface DidResolutionResult {
  didDocument: DidDocument | null
  didResolutionMetadata: DidResolutionMetadata
  didDocumentMetadata: DidDocumentMetadata
}

export interface DidMethod {
  readonly methodName: string | readonly string[]
  resolve(did: string): Promise<DidResolutionResult> | DidResolutionResult
  createPrincipal?(options: Record<string, unknown>): unknown
}