/**
 * Host-signed binding for grant approval (bound DID ↔ approved grant payload).
 * Canonical payload is hashed; hosts sign UTF-8 bytes with secp256k1 (prehash SHA-256).
 */

import { Buffer } from 'buffer'
import { sha256 } from '@noble/hashes/sha2.js'
import { createError } from '../error.js'
import type { PrivateKey, PublicKey } from '../crypto/keys.js'

export const GRANT_APPROVAL_BINDING_VERSION = 1 as const

export type GrantApprovalBindingPayload = {
  v: typeof GRANT_APPROVAL_BINDING_VERSION
  grantId: string
  boundDid: string
  seekerCiphertextHash: string
}

export function hashSeekerCiphertext(seekerCiphertext: string): string {
  const material = String(seekerCiphertext).trim()
  const bytes = new TextEncoder().encode(material)
  return Buffer.from(sha256(bytes)).toString('hex')
}

export function buildGrantApprovalBindingPayload(opts: {
  grantId: string
  boundDid: string
  seekerCiphertext: string
}): GrantApprovalBindingPayload {
  const grantId = String(opts.grantId).trim()
  const boundDid = String(opts.boundDid).trim()
  if (!grantId) {
    throw createError('GRANT_BINDING_INVALID', 'grant approval binding requires grantId')
  }
  if (!boundDid.startsWith('did:')) {
    throw createError('GRANT_BINDING_INVALID', 'grant approval binding requires boundDid')
  }
  const seekerCiphertext = String(opts.seekerCiphertext).trim()
  if (!seekerCiphertext) {
    throw createError('GRANT_BINDING_INVALID', 'grant approval binding requires seekerCiphertext')
  }
  return {
    v: GRANT_APPROVAL_BINDING_VERSION,
    grantId,
    boundDid,
    seekerCiphertextHash: hashSeekerCiphertext(seekerCiphertext)
  }
}

/** Stable JSON for signing (sorted top-level keys). */
export function canonicalGrantApprovalBindingMessage(payload: GrantApprovalBindingPayload): string {
  const ordered: Record<string, string | number> = {}
  for (const key of Object.keys(payload).sort()) {
    ordered[key] = payload[key as keyof GrantApprovalBindingPayload]
  }
  return JSON.stringify(ordered)
}

export function grantApprovalBindingMessageBuffer(payload: GrantApprovalBindingPayload): Buffer {
  return Buffer.from(canonicalGrantApprovalBindingMessage(payload), 'utf8')
}

export async function signGrantApprovalBinding(
  privateKey: PrivateKey,
  payload: GrantApprovalBindingPayload
): Promise<string> {
  return privateKey.signMessage(grantApprovalBindingMessageBuffer(payload))
}

export async function verifyGrantApprovalBindingSignature(
  publicKey: PublicKey,
  payload: GrantApprovalBindingPayload,
  signatureHex: string
): Promise<boolean> {
  const sig = String(signatureHex).trim()
  if (!/^[0-9a-fA-F]{128}$/.test(sig)) {
    return false
  }
  return publicKey.verifyMessage(Buffer.from(sig, 'hex'), grantApprovalBindingMessageBuffer(payload))
}