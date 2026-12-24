/** Portable byte helpers (Node 26 + browser); no `node:buffer` or npm `buffer`. */

import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'

export type ByteInput = Uint8Array | string

const textEncoder = new TextEncoder()
/** Fatal: invalid UTF-8 throws instead of being silently replaced with U+FFFD. */
const textDecoder = new TextDecoder('utf-8', { fatal: true })

export function utf8Encode(value: string): Uint8Array {
  return textEncoder.encode(value)
}

export function utf8Decode(value: Uint8Array): string {
  return textDecoder.decode(value)
}

export function toBytes(input: ByteInput, encoding?: 'hex' | 'utf8'): Uint8Array {
  if (typeof input === 'string') {
    if (encoding === 'utf8') {
      return utf8Encode(input)
    }
    return hexToBytes(input)
  }
  return input
}

export function allocBytes(size: number, fill = 0): Uint8Array {
  const out = new Uint8Array(size)
  if (fill !== 0) {
    out.fill(fill)
  }
  return out
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

export function bytesToHexString(bytes: Uint8Array): string {
  return bytesToHex(bytes)
}

export function decodeBase64ToBytes(encoded: string): Uint8Array {
  const binary = atob(encoded)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

export function encodeBytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary)
}