import {
  configureDisplayRegistry,
  createDisplayRegistry
} from '@local-hosting/did/display'

import { DEMO_WORDLISTS } from './demo-wordlists.ts'

const profile = {
  wordlists: DEMO_WORDLISTS,
  seedIncludesKind: false,
  dedupSlots: false
} as const

/** Activate example nickname/color registry (browser + CLI demos). */
export function configureExampleDisplayRegistry(): void {
  configureDisplayRegistry(
    createDisplayRegistry({
      defaultKind: 'user',
      fallback: profile,
      profilesByKind: {
        user: profile
      }
    })
  )
}