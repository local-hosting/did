import { describe, expect, it } from 'vitest'
import {
  configureEntitySigningRegistry,
  createEntitySigningRegistry
} from '../../src/methods/entity-signing/index.js'
import { sha256Entropy, vitestWorkerNamespace } from '../../src/testing/index.js'
import { prewarmSigningPrincipalPool } from '../../src/testing/signing-principal-pool.js'

describe('testing utilities', () => {
  it('sha256Entropy is stable for the same label', () => {
    const a = sha256Entropy('lh-did:test:slot:0')
    const b = sha256Entropy('lh-did:test:slot:0')
    expect(Buffer.from(a).equals(b)).toBe(true)
    expect(a.length).toBe(32)
  })

  it('vitestWorkerNamespace returns main on the test runner thread', () => {
    expect(vitestWorkerNamespace()).toBe('main')
  })

  it('prewarmSigningPrincipalPool mints registered entity kind', async () => {
    configureEntitySigningRegistry(createEntitySigningRegistry({ methods: ['user'] }))
    const rows = await prewarmSigningPrincipalPool({
      size: 2,
      kind: 'user',
      seedForSlot: index => sha256Entropy(`lh-did:test-pool:user:${index}`)
    })
    expect(rows).toHaveLength(2)
    expect(rows[0]!.did).toMatch(/^did:user:z/)
    expect(rows[1]!.did).not.toBe(rows[0]!.did)
  })
})