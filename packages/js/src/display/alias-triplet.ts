import { md5 } from '@noble/hashes/legacy.js'
import { utf8ToBytes } from '@noble/hashes/utils.js'
import { createError } from '../error.js'
import { compressBytes } from './compress.js'

/** Three word lists for `word-word-word` aliases (slot lengths need not match). */
export type AliasWordTriplet = readonly [
  readonly string[],
  readonly string[],
  readonly string[]
]

export type GenerateAliasFromTripletOptions = {
  /**
   * Skip words already chosen in earlier slots (themed kinds).
   * User-style animal aliases typically leave this false.
   */
  dedupSlots?: boolean
  /** Lowercase each word before join (default true). */
  lowercase?: boolean
}

/**
 * Deterministic `word-word-word` from UTF-8 seed via MD5 → compress → list index.
 * Same pipeline as angry-purple-tiger / Helium animal names.
 */
export function generateAliasFromTriplet(
  plainInput: string,
  wordlists: AliasWordTriplet,
  options: GenerateAliasFromTripletOptions = {}
): string {
  if (!plainInput || typeof plainInput !== 'string') {
    throw createError('ALIAS_INPUT', 'Alias input must be a non-empty string')
  }
  const dedupSlots = options.dedupSlots === true
  const lowercase = options.lowercase !== false

  const digest = md5(utf8ToBytes(plainInput))
  const bytes = Array.from(digest)
  const [i0, i1, i2] = compressBytes(bytes, 3)
  if (i0 === undefined || i1 === undefined || i2 === undefined) {
    throw createError('ALIAS_COMPRESS', 'Internal: expected three alias indices')
  }

  const [list0, list1, list2] = wordlists
  const pick = (list: readonly string[], i: number, used: Set<string>, label: 0 | 1 | 2): string => {
    const len = list.length
    if (len === 0) {
      throw createError('ALIAS_THEME', `Alias word list ${label} is empty`)
    }
    if (!dedupSlots) {
      const w = list[i % len]
      if (w === undefined) {
        throw createError('ALIAS_THEME', `Alias list index out of range (${label})`)
      }
      return w
    }
    for (let o = 0; o < len; o += 1) {
      const w = list[(i + o) % len]
      if (w !== undefined && !used.has(w)) {
        return w
      }
    }
    const w = list[i % len]
    if (w === undefined) {
      throw createError('ALIAS_THEME', `Alias list index out of range (${label})`)
    }
    return w
  }

  const used = new Set<string>()
  const w0 = pick(list0, i0, used, 0)
  used.add(w0)
  const w1 = pick(list1, i1, used, 1)
  used.add(w1)
  const w2 = pick(list2, i2, used, 2)

  const words = [w0, w1, w2]
  return (lowercase ? words.map(w => w.toLowerCase()) : words).join('-')
}

/** Title-case with spaces: `ripe-umber-sparrow` → `Ripe Umber Sparrow`. */
export function aliasToName(alias: string): string {
  if (!alias || typeof alias !== 'string') return alias
  return alias
    .split('-')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ')
}
