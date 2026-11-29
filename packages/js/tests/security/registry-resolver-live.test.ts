import { afterEach, describe, expect, it } from 'vitest'
import { Buffer } from 'node:buffer'
import { PrivateKey } from '../../src/crypto/keys.js'
import { addMulticodecPrefix } from '../../src/crypto/multicodec.js'
import {
  configureEntitySigningRegistry,
  createEntitySigningRegistry,
  DEFAULT_ENTITY_SIGNING_REGISTRY,
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey
} from '../../src/methods/entity-signing/index.js'
import { createResolver } from '../../src/resolve/create-resolver.js'
import { publicKeyForVerificationMethod } from '../../src/resolve/verify-via-vm.js'

describe('entity registry vs default resolver', () => {
  afterEach(() => {
    configureEntitySigningRegistry(DEFAULT_ENTITY_SIGNING_REGISTRY)
  })

  it('default createResolver tracks configureEntitySigningRegistry (narrow methods)', async () => {
    const pub = await new PrivateKey(Buffer.alloc(32, 2)).toPublicKey()
    const multibase = multibaseKeyIdFromPublicKey(pub, addMulticodecPrefix)
    const hostDid = formatEntityDidUri('host', multibase)

    configureEntitySigningRegistry(
      createEntitySigningRegistry({ methods: ['user', 'worker', 'agent'] })
    )
    const resolver = createResolver()
    const narrowed = await resolver.resolve(hostDid)
    expect(narrowed.didDocument).toBeNull()
    expect(narrowed.didResolutionMetadata.error).toBe('methodNotSupported')

    await expect(publicKeyForVerificationMethod(hostDid)).rejects.toThrow()
  })

  it('default createResolver resolves alias methods from the active registry', async () => {
    const pub = await new PrivateKey(Buffer.alloc(32, 3)).toPublicKey()
    const multibase = multibaseKeyIdFromPublicKey(pub, addMulticodecPrefix)
    const serverDid = `did:server:${multibase}`

    const resolver = createResolver()
    const result = await resolver.resolve(serverDid)
    expect(result.didDocument?.id).toBe(serverDid)
  })
})
