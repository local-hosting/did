import { createError } from '../error.js'

export type ParsedDidUri = {
  methodName: string
  methodSpecificId: string
  didUrl?: string
  fragment?: string
}

const DID_URI_RE = /^did:([a-z0-9]+):([^#?]+)(#([^?]*))?(\?.*)?$/i

export function parseDidUri(input: string): ParsedDidUri {
  const trimmed = input.trim()
  const match = trimmed.match(DID_URI_RE)
  if (!match) {
    throw createError('DID_PARSE', 'Invalid DID syntax')
  }
  const methodName = match[1]?.toLowerCase() ?? ''
  const methodSpecificId = match[2] ?? ''
  const fragment = match[4]
  return {
    methodName,
    methodSpecificId,
    didUrl: trimmed,
    ...(fragment !== undefined ? { fragment } : {})
  }
}