import { generateMnemonic, mnemonicToSeed, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import type { EntityKind } from '@local-hosting/did'
import type { SigningPrincipal } from '@local-hosting/did/principal'
import { createSigningPrincipalFromSeed } from '@local-hosting/did/principal'

/** New 24-word English BIP39 phrase (256-bit entropy). */
export function generateMnemonic24(): string {
  return generateMnemonic(wordlist, 256)
}

export function normalizeMnemonicPhrase(raw: string): string {
  return raw.trim().toLowerCase().replace(/\s+/g, ' ')
}

export function mnemonicWordCount(mnemonic: string): number {
  const normalized = normalizeMnemonicPhrase(mnemonic)
  if (!normalized) return 0
  return normalized.split(' ').length
}

export function assertValidMnemonic(mnemonic: string): void {
  const normalized = normalizeMnemonicPhrase(mnemonic)
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('Invalid BIP39 mnemonic (use 12–24 English words from the BIP39 list)')
  }
}

export async function bip39SeedFromMnemonic(mnemonic: string): Promise<Uint8Array> {
  const normalized = normalizeMnemonicPhrase(mnemonic)
  assertValidMnemonic(normalized)
  return new Uint8Array(await mnemonicToSeed(normalized, '', wordlist))
}

export async function createSigningPrincipalFromMnemonic(
  mnemonic: string,
  kind: EntityKind = 'user'
): Promise<SigningPrincipal> {
  const seed = await bip39SeedFromMnemonic(mnemonic)
  return createSigningPrincipalFromSeed(seed, kind)
}

export async function proveConsistentDidFromMnemonic(
  mnemonic: string,
  kind: EntityKind = 'user'
): Promise<{ principal: SigningPrincipal; didA: string; didB: string; consistent: boolean }> {
  const seed = await bip39SeedFromMnemonic(mnemonic)
  const first = await createSigningPrincipalFromSeed(seed, kind)
  const second = await createSigningPrincipalFromSeed(seed, kind)
  return {
    principal: first,
    didA: first.did,
    didB: second.did,
    consistent: first.did === second.did
  }
}