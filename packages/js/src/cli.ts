#!/usr/bin/env node
import { TextDecoder } from 'node:util'
import { base64urlnopad } from '@scure/base'
import { parseDidUri } from './parse/index.js'
import { getErrorMessage } from './error.js'
import { createResolver, publicKeyForVerificationMethod } from './resolve/index.js'
import {
  verifyQuantumIdentity,
  verifyQuantumSignature,
  parseQuantumPublicIdentity,
  parseQuantumSignature
} from './experimental/quantum.js'

const help = `Usage:
  did parse <did>
  did resolve <did>
  did verify-signature --did <expected-did>
  did quantum verify-identity --did <expected-did> [--portable]
  did quantum verify-signature --did <expected-did> [--portable]

Verification commands read public JSON from standard input. See the package
README for input formats. Parsing or resolving a DID does not authenticate it.
`
const maxInputBytes = 1024 * 1024

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

async function readJson(): Promise<unknown> {
  if (process.stdin.isTTY) throw new Error('Provide public JSON on standard input')
  const decoder = new TextDecoder('utf-8', { fatal: true })
  const parts: string[] = []
  let bytes = 0
  for await (const chunk of process.stdin) {
    if (!(chunk instanceof Uint8Array)) throw new Error('Expected byte input')
    bytes += chunk.byteLength
    if (bytes > maxInputBytes) throw new Error('Input exceeds 1 MiB')
    parts.push(decoder.decode(chunk, { stream: true }))
  }
  parts.push(decoder.decode())
  try {
    return JSON.parse(parts.join('')) as unknown
  } catch {
    throw new Error('Invalid JSON input')
  }
}

function quantumArgs(args: string[]): { expectedDid: string; backend: 'native' | 'portable' } {
  let expectedDid: string | undefined
  let backend: 'native' | 'portable' = 'native'
  let portableSeen = false
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--did' && expectedDid === undefined && args[i + 1] && !args[i + 1].startsWith('-')) {
      expectedDid = args[++i]
    } else if (args[i] === '--portable' && !portableSeen) {
      backend = 'portable'
      portableSeen = true
    } else {
      throw new Error('Invalid arguments; use --did <expected-did> [--portable]')
    }
  }
  if (!expectedDid) throw new Error('Expected DID is required')
  return { expectedDid, backend }
}

function messageBytes(value: unknown): Uint8Array {
  if (typeof value !== 'string') throw new Error('Message must be unpadded base64url')
  const bytes = base64urlnopad.decode(value)
  if (base64urlnopad.encode(bytes) !== value) throw new Error('Message must be unpadded base64url')
  return bytes
}

async function main(args: string[]): Promise<void> {
  if (args.length === 0 || (args.length === 1 && (args[0] === '--help' || args[0] === '-h'))) {
    process.stdout.write(help)
    return
  }
  if (args[0] === 'parse' && args.length === 2) {
    process.stdout.write(`${JSON.stringify(parseDidUri(args[1]))}\n`)
    return
  }
  if (args[0] === 'resolve' && args.length === 2) {
    const result = await createResolver().resolve(args[1])
    process.stdout.write(`${JSON.stringify(result)}\n`)
    if (!result.didDocument) process.exitCode = 1
    return
  }
  if (args[0] === 'verify-signature') {
    const { expectedDid, backend } = quantumArgs(args.slice(1))
    if (backend !== 'native') throw new Error('--portable is only supported for quantum verification')
    const input = await readJson()
    if (!record(input) || typeof input.signature !== 'string') {
      throw new Error('Expected message and signature JSON fields')
    }
    const key = await publicKeyForVerificationMethod(expectedDid)
    const valid = await key.verifyMessage(input.signature, messageBytes(input.message))
    process.stdout.write(`${JSON.stringify({ valid })}\n`)
    if (!valid) process.exitCode = 1
    return
  }
  if (args[0] !== 'quantum' || !['verify-identity', 'verify-signature'].includes(args[1])) {
    throw new Error('Unknown command; use --help')
  }
  const { expectedDid, backend } = quantumArgs(args.slice(2))
  process.stderr.write('Warning: quantum profile is experimental and not production-ready.\n')
  const input = await readJson()
  let valid: boolean
  if (args[1] === 'verify-identity') {
    valid = await verifyQuantumIdentity(parseQuantumPublicIdentity(input), expectedDid, { backend })
  } else {
    if (!record(input)) {
      throw new Error('Expected identity, message and signature JSON fields')
    }
    valid = await verifyQuantumSignature(parseQuantumPublicIdentity(input.identity), expectedDid, messageBytes(input.message), parseQuantumSignature(input.signature), { backend })
  }
  process.stdout.write(`${JSON.stringify({ valid })}\n`)
  if (!valid) process.exitCode = 1
}

main(process.argv.slice(2)).catch((error: unknown) => {
  process.stderr.write(`did: ${getErrorMessage(error)}\n`)
  process.exitCode = 1
})
