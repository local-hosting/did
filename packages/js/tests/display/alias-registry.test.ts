import { afterEach, describe, expect, it } from 'vitest'
import {
  aliasFromDid,
  colorFromDid,
  configureDisplayRegistry,
  createDisplayRegistry,
  DEFAULT_DISPLAY_REGISTRY,
  extendDisplayRegistry,
  generateAliasFromTriplet,
  getDisplayRegistry
} from '../../src/display/index.js'
import { configureEntitySigningRegistry, createEntitySigningRegistry } from '../../src/methods/entity-signing/index.js'

const ADJ = ['ripe', 'bold', 'calm'] as const
const COL = ['amber', 'umber', 'jade'] as const
const ANI = ['sparrow', 'otter', 'finch'] as const
const NOUN = ['ridge', 'grove', 'brook'] as const

const USER_DID =
  'did:user:z7r8ot6vNETY4CZzgd3Jqio2y5QhyHLkMdFnguR7Yqn6QuTA6E3TWsPqit12dr7Kc69ZTM8FPrNvViVmTj7qrT1PD4iJP'
const DEVICE_DID =
  'did:device:z7r8ot6vNETY4CZzgd3Jqio2y5QhyHLkMdFnguR7Yqn6QuTA6E3TWsPqit12dr7Kc69ZTM8FPrNvViVmTj7qrT1PD4iJP'

afterEach(() => {
  configureDisplayRegistry(DEFAULT_DISPLAY_REGISTRY)
  configureEntitySigningRegistry(
    createEntitySigningRegistry({
      methods: ['user', 'agent', 'host', 'worker', 'org'],
      methodAliases: { server: 'host', bot: 'agent' }
    })
  )
})

describe('generateAliasFromTriplet', () => {
  it('is deterministic', () => {
    const a = generateAliasFromTriplet('seed', [ADJ, COL, ANI])
    const b = generateAliasFromTriplet('seed', [ADJ, COL, ANI])
    expect(a).toBe(b)
    expect(a.split('-')).toHaveLength(3)
  })
})

describe('display registry', () => {
  it('lets apps register custom kinds and wordlists', () => {
    configureEntitySigningRegistry(
      createEntitySigningRegistry({
        methods: ['user', 'device'],
        methodAliases: {}
      })
    )
    const registry = createDisplayRegistry({
      fallback: { wordlists: [ADJ, COL, ANI], seedIncludesKind: false, dedupSlots: false },
      profilesByKind: {
        user: { wordlists: [ADJ, COL, ANI], seedIncludesKind: false, dedupSlots: false },
        device: { wordlists: [ADJ, COL, NOUN], seedIncludesKind: true, dedupSlots: true }
      }
    })
    configureDisplayRegistry(registry)

    const userAlias = aliasFromDid(USER_DID)
    const deviceAlias = aliasFromDid(DEVICE_DID)
    expect(userAlias).toMatch(/^[a-z]+-[a-z]+-[a-z]+$/)
    expect(deviceAlias).toMatch(/^[a-z]+-[a-z]+-[a-z]+$/)
    // Same key material, different kind profiles → different seeds → usually different aliases
    expect(userAlias).not.toBe(deviceAlias)
  })

  it('extendDisplayRegistry merges profiles for third-party apps', () => {
    const base = createDisplayRegistry({
      fallback: { wordlists: [ADJ, COL, ANI], seedIncludesKind: false },
      profilesByKind: {
        user: { wordlists: [ADJ, COL, ANI], seedIncludesKind: false }
      }
    })
    const extended = extendDisplayRegistry(base, {
      profilesByKind: {
        device: { wordlists: [ADJ, COL, NOUN], seedIncludesKind: true, dedupSlots: true }
      }
    })
    expect(extended.profilesByKind.has('user')).toBe(true)
    expect(extended.profilesByKind.has('device')).toBe(true)
    expect(extended.profilesByKind.get('user')?.wordlists[2]).toBe(ANI)
  })

  it('per-call wordlists override the registry', () => {
    configureDisplayRegistry(DEFAULT_DISPLAY_REGISTRY)
    const custom = aliasFromDid(USER_DID, { wordlists: [ADJ, COL, ANI], kind: 'user' })
    expect(custom.split('-')).toHaveLength(3)
    expect(getDisplayRegistry()).toBe(DEFAULT_DISPLAY_REGISTRY)
  })

  it('colorFromDid uses registry colorFromSeed hook', () => {
    const registry = createDisplayRegistry({
      fallback: { wordlists: [ADJ, COL, ANI] },
      colorFromSeed: () => '#abcdef'
    })
    expect(colorFromDid(USER_DID, { registry })).toBe('#abcdef')
  })
})
