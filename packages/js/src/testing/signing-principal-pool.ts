import type { SeedInput } from '../types/bytes.js'
import type { EntityKind } from '../types/alias.js'
import type { SigningPrincipal } from '../types/identity.js'
import { createSigningPrincipalFromSeed } from '../principal/signing-principal.js'
import { pregeneratePool } from './pregenerate-pool.js'

export type SigningPrincipalPoolConfig = {
  size: number
  kind: EntityKind
  /** Seed bytes (or string) per slot — caller keeps labels deterministic. */
  seedForSlot: (slotIndex: number) => SeedInput
}

/**
 * Pre-mint {@link SigningPrincipal} rows for conformance or perf-sensitive tests.
 */
export async function prewarmSigningPrincipalPool(
  config: SigningPrincipalPoolConfig
): Promise<SigningPrincipal[]> {
  return pregeneratePool(config.size, async index => {
    const seed = config.seedForSlot(index)
    return createSigningPrincipalFromSeed(seed, config.kind)
  })
}

/** LIFO stack over prewarmed principals (optional acquire helper). */
export class SigningPrincipalPool {
  private readonly stack: SigningPrincipal[]

  private constructor(items: SigningPrincipal[]) {
    this.stack = items
  }

  static async create(config: SigningPrincipalPoolConfig): Promise<SigningPrincipalPool> {
    const items = await prewarmSigningPrincipalPool(config)
    return new SigningPrincipalPool(items)
  }

  acquire(): SigningPrincipal {
    const row = this.stack.pop()
    if (!row) {
      throw new Error('SigningPrincipalPool exhausted')
    }
    return row
  }

  release(principal: SigningPrincipal): void {
    this.stack.push(principal)
  }

  remaining(): number {
    return this.stack.length
  }
}