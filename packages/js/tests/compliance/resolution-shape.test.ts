import { describe, expect, it } from 'vitest'
import { createResolver } from '../../src/resolve/create-resolver.ts'
import { Buffer } from 'node:buffer'
import { PrivateKey } from '../../src/crypto/keys.ts'
import { formatEntityDidFromPublicKey } from '../../src/methods/entity-signing/entity-method.ts'
import { secp256k1 } from '@noble/curves/secp256k1.js'

describe('DidResolutionResult shape', () => {
  it('resolves entity signing DID with verificationMethod and relationships', async () => {
    const pk = await new PrivateKey(Buffer.from(secp256k1.utils.randomSecretKey())).toPublicKey()
    const did = formatEntityDidFromPublicKey('user', pk)
    const resolver = createResolver()
    const result = await resolver.resolve(did)
    expect(result.didDocument).not.toBeNull()
    expect(result.didResolutionMetadata).toBeDefined()
    expect(result.didDocumentMetadata).toBeDefined()
    expect(result.didDocument?.verificationMethod?.[0]?.id).toBe(`${did}#key-1`)
    expect(result.didDocument?.authentication?.[0]).toBe(`${did}#key-1`)
  })
})