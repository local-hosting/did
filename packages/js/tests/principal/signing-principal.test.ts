import { describe, expect, it, afterEach } from 'vitest'
import { Buffer } from 'node:buffer'
import {
  configureEntitySigningRegistry,
  createEntitySigningRegistry,
  DEFAULT_ENTITY_SIGNING_REGISTRY
} from '../../src/methods/entity-signing/registry.js'
import {
  createSigningPrincipalFromSeed,
  entitySigningDidFromPublicKey
} from '../../src/principal/signing-principal.js'

describe('signing principal', () => {
  afterEach(() => {
    configureEntitySigningRegistry(DEFAULT_ENTITY_SIGNING_REGISTRY)
  })

  it('explicit entity kind yields distinct DIDs from the same seed (mnemonic does not encode kind)', async () => {
    configureEntitySigningRegistry(createEntitySigningRegistry({ methods: ['user', 'worker', 'agent'] }))
    const seed = Buffer.alloc(64, 9)
    const user = await createSigningPrincipalFromSeed(seed, 'user')
    const worker = await createSigningPrincipalFromSeed(seed, 'worker')
    expect(user.did).toMatch(/^did:user:z/)
    expect(worker.did).toMatch(/^did:worker:z/)
    expect(user.did).not.toBe(worker.did)
    const agent = await createSigningPrincipalFromSeed(seed, 'agent')
    expect(agent.did).toMatch(/^did:agent:z/)
    expect(new Set([user.did, worker.did, agent.did]).size).toBe(3)
  })

  it('formats the same DID from the principal public key', async () => {
    configureEntitySigningRegistry(createEntitySigningRegistry({ methods: ['user'] }))
    const seed = Buffer.alloc(64, 3)
    const user = await createSigningPrincipalFromSeed(seed, 'user')
    expect(entitySigningDidFromPublicKey(user.publicKey, 'user')).toBe(user.did)
  })

  it('rejects unregistered entity kind', async () => {
    configureEntitySigningRegistry(createEntitySigningRegistry({ methods: ['user'] }))
    const seed = Buffer.alloc(64, 1)
    await expect(createSigningPrincipalFromSeed(seed, 'locker')).rejects.toThrow(
      /Unregistered entity signing method/
    )
  })
})