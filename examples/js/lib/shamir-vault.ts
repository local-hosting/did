import type { EntityKind } from '@local-hosting/did'
import { combineShares, PrivateKey, splitSecret, type ShamirShare } from '@local-hosting/did/crypto'
import {
  createSigningPrincipalFromKeys,
  entitySigningDidFromPublicKey,
  type SigningPrincipal
} from '@local-hosting/did/principal'

import { DEMO_MNEMONIC_24 } from './demo-golden-mnemonic.ts'
import { createSigningPrincipalFromMnemonic } from './mnemonic-principal.ts'

/** Demo policy: any 2 of 3 shares reconstruct the signing key. */
export const VAULT_THRESHOLD = 2
export const VAULT_SHARE_COUNT = 3

export const VAULT_HOLDERS = {
  1: 'IndexedDB',
  2: 'sessionStorage',
  3: 'recovery copy'
} as const

export type StoredShamirShare = {
  index: number
  threshold: number
  valueHex: string
}

export type ShamirVaultDemoResult = {
  did: string
  restoredDid: string
  pairDids: { shares: string; did: string; match: boolean }[]
  oneShareRejected: boolean
  oneShareError: string
  duplicateRejected: boolean
  duplicateError: string
  vaultOk: boolean
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = ''
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0')
  }
  return hex
}

export function hexToBytes(hex: string): Uint8Array {
  const normalized = hex.trim().toLowerCase()
  if (normalized.length === 0 || normalized.length % 2 !== 0 || /[^0-9a-f]/.test(normalized)) {
    throw new Error('Share value must be even-length hex')
  }
  const out = new Uint8Array(normalized.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(normalized.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function encodeShare(share: ShamirShare): StoredShamirShare {
  return {
    index: share.index,
    threshold: share.threshold,
    valueHex: bytesToHex(share.value)
  }
}

export function decodeShare(stored: StoredShamirShare): ShamirShare {
  if (!Number.isInteger(stored.index) || !Number.isInteger(stored.threshold)) {
    throw new Error('Share index and threshold must be integers')
  }
  return {
    index: stored.index,
    threshold: stored.threshold,
    value: hexToBytes(stored.valueHex)
  }
}

export function parseStoredShare(raw: string): StoredShamirShare {
  const parsed: unknown = JSON.parse(raw)
  if (parsed === null || typeof parsed !== 'object') {
    throw new Error('Share JSON must be an object')
  }
  const row = parsed as Record<string, unknown>
  if (typeof row.index !== 'number' || typeof row.threshold !== 'number' || typeof row.valueHex !== 'string') {
    throw new Error('Share JSON needs index, threshold, and valueHex')
  }
  return { index: row.index, threshold: row.threshold, valueHex: row.valueHex }
}

export function formatStoredShare(share: ShamirShare): string {
  return JSON.stringify(encodeShare(share), null, 2)
}

/** Copy the 32-byte signing key, split 2-of-3, then wipe the copy. */
export function splitSigningKey(principal: SigningPrincipal): ShamirShare[] {
  const secret = principal.privateKey.toBuffer().slice()
  try {
    return splitSecret(secret, VAULT_THRESHOLD, VAULT_SHARE_COUNT)
  } finally {
    secret.fill(0)
  }
}

export async function principalFromSigningKeyBytes(
  secret: Uint8Array,
  kind: EntityKind = 'user'
): Promise<SigningPrincipal> {
  const privateKey = new PrivateKey(secret)
  const publicKey = await privateKey.toPublicKey()
  const did = entitySigningDidFromPublicKey(publicKey, kind)
  return createSigningPrincipalFromKeys(kind, privateKey, publicKey, did)
}

export async function restorePrincipalFromShares(
  shares: readonly ShamirShare[],
  kind: EntityKind = 'user'
): Promise<SigningPrincipal> {
  const secret = combineShares(shares)
  try {
    return await principalFromSigningKeyBytes(secret, kind)
  } finally {
    secret.fill(0)
  }
}

export function expectShareCombineFailure(shares: readonly ShamirShare[], pattern: RegExp): string {
  try {
    combineShares(shares)
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    if (!pattern.test(message)) {
      throw new Error(`Unexpected combine error: ${message}`)
    }
    return message
  }
  throw new Error('Combine succeeded but should have failed')
}

function pairLabel(left: ShamirShare, right: ShamirShare): string {
  return `${left.index}+${right.index}`
}

export async function runShamirVaultDemo(options?: {
  mnemonic?: string
  kind?: EntityKind
}): Promise<ShamirVaultDemoResult> {
  const kind = options?.kind ?? 'user'
  const principal = await createSigningPrincipalFromMnemonic(options?.mnemonic ?? DEMO_MNEMONIC_24, kind)
  const shares = splitSigningKey(principal)

  const pairs: [ShamirShare, ShamirShare][] = [
    [shares[0]!, shares[1]!],
    [shares[0]!, shares[2]!],
    [shares[1]!, shares[2]!]
  ]

  const pairDids: ShamirVaultDemoResult['pairDids'] = []
  for (const [left, right] of pairs) {
    const restored = await restorePrincipalFromShares([left, right], kind)
    pairDids.push({
      shares: pairLabel(left, right),
      did: restored.did,
      match: restored.did === principal.did
    })
  }

  const oneShareError = expectShareCombineFailure([shares[0]!], /threshold/i)
  const duplicateError = expectShareCombineFailure([shares[0]!, shares[0]!], /duplicate/i)
  const restored = await restorePrincipalFromShares([shares[0]!, shares[2]!], kind)
  const vaultOk =
    pairDids.every(row => row.match) && restored.did === principal.did && shares.length === VAULT_SHARE_COUNT

  return {
    did: principal.did,
    restoredDid: restored.did,
    pairDids,
    oneShareRejected: true,
    oneShareError,
    duplicateRejected: true,
    duplicateError,
    vaultOk
  }
}

export function formatShamirVaultDemo(result: ShamirVaultDemoResult): string {
  const lines = [
    `did: ${result.did}`,
    `split: ${VAULT_THRESHOLD}-of-${VAULT_SHARE_COUNT}`,
    `holders: 1=${VAULT_HOLDERS[1]} · 2=${VAULT_HOLDERS[2]} · 3=${VAULT_HOLDERS[3]}`
  ]
  for (const row of result.pairDids) {
    lines.push(`combine ${row.shares}: ${row.match ? 'ok' : 'mismatch'}`)
  }
  lines.push(`one share: rejected (${result.oneShareError})`)
  lines.push(`duplicate share: rejected (${result.duplicateError})`)
  lines.push(`restored did: ${result.restoredDid}`)
  lines.push(`vault: ${result.vaultOk ? 'ok' : 'failed'}`)
  return lines.join('\n')
}
