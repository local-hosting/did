import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { beforeAll, describe, expect, it } from 'vitest'
import { base64urlnopad } from '@scure/base'
import { QuantumIdentity } from '../../src/experimental/quantum.js'
import { PrivateKey } from '../../src/crypto/keys.js'
import { encodeDidJwkFromPublicKey } from '../../src/methods/jwk/jwk-method.js'

const cli = fileURLToPath(new URL('../../src/cli.ts', import.meta.url))
const portable = { backend: 'portable' } as const
const message = new TextEncoder().encode('public interoperability test')
let identity: QuantumIdentity

function run(args: string[], input?: string) {
  return spawnSync(process.execPath, ['--import', 'tsx', cli, ...args], {
    encoding: 'utf8',
    input
  })
}

beforeAll(async () => {
  identity = await QuantumIdentity.fromSeed(new Uint8Array(64).fill(3), portable)
})

describe('DID CLI', () => {
  it('parses a DID without claiming authentication and rejects malformed syntax', () => {
    const parsed = run(['parse', 'did:key:zExample'])
    expect(parsed.status).toBe(0)
    expect(JSON.parse(parsed.stdout)).toMatchObject({ methodName: 'key', methodSpecificId: 'zExample' })
    expect(run(['parse', 'not-a-did']).status).toBe(1)
    expect(run(['parse', 'did:key:zExample', 'extra']).status).toBe(1)
  })

  it('resolves a DID and verifies its secp256k1 signatures', async () => {
    const key = new PrivateKey(new Uint8Array(32).fill(4))
    const did = encodeDidJwkFromPublicKey(await key.toPublicKey())
    const resolved = run(['resolve', did])
    expect(resolved.status).toBe(0)
    expect(JSON.parse(resolved.stdout).didDocument.id).toBe(did)
    expect(run(['resolve', 'did:unknown:example']).status).toBe(1)
    const input = { message: base64urlnopad.encode(message), signature: await key.signMessage(message) }
    const verified = run(['verify-signature', '--did', did], JSON.stringify(input))
    expect(verified.status).toBe(0)
    expect(JSON.parse(verified.stdout)).toEqual({ valid: true })
    const altered = run(['verify-signature', '--did', did], JSON.stringify({ ...input, message: 'AA' }))
    expect(altered.status).toBe(1)
    expect(JSON.parse(altered.stdout)).toEqual({ valid: false })
  })

  it('verifies a hybrid identity only against the supplied DID', () => {
    const publicIdentity = identity.publicIdentity
    const input = JSON.stringify(publicIdentity)
    const verified = run(['quantum', 'verify-identity', '--did', publicIdentity.did, '--portable'], input)
    expect(verified.status).toBe(0)
    expect(JSON.parse(verified.stdout)).toEqual({ valid: true })
    expect(verified.stderr).toContain('experimental')
    const wrongDid = run(['quantum', 'verify-identity', '--did', `${publicIdentity.did}x`, '--portable'], input)
    expect(wrongDid.status).toBe(1)
    expect(JSON.parse(wrongDid.stdout)).toEqual({ valid: false })
    expect(run(['quantum', 'verify-identity', '--portable'], input).status).toBe(1)
  })

  it('verifies hybrid signatures and rejects altered messages and malformed input', async () => {
    const sig = await identity.sign(message)
    const args = ['quantum', 'verify-signature', '--did', identity.publicIdentity.did, '--portable']
    const input = { identity: identity.publicIdentity, message: base64urlnopad.encode(message), signature: sig }
    const verified = run(args, JSON.stringify(input))
    expect(verified.status).toBe(0)
    expect(JSON.parse(verified.stdout)).toEqual({ valid: true })
    const altered = run(args, JSON.stringify({ ...input, message: base64urlnopad.encode(new Uint8Array([0])) }))
    expect(altered.status).toBe(1)
    expect(JSON.parse(altered.stdout)).toEqual({ valid: false })
    expect(run(args, JSON.stringify({ ...input, message: `${input.message}=` })).status).toBe(1)
    expect(run(args, '{not json').status).toBe(1)
    const oversized = run(args, ' '.repeat(1024 * 1024 + 1))
    expect(oversized.status).toBe(1)
    expect(oversized.stderr).toContain('Input exceeds 1 MiB')
  })
})
