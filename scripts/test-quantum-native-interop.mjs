import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { QuantumIdentity, encryptQuantum, verifyQuantumIdentity, verifyQuantumSignature } from '../packages/js/dist/experimental/quantum.js'

// Public test material only; never use this phrase for a real identity.
const fixture = JSON.parse(readFileSync(new URL('../vectors/quantum-experimental.vectors.json', import.meta.url), 'utf8'))
const phrase = fixture.mnemonic
assert.equal(validateMnemonic(phrase, wordlist), true)
const seed = mnemonicToSeedSync(phrase)
const message = new TextEncoder().encode('cross-platform hybrid operation')
const temporaryDirectory = mkdtempSync(join(tmpdir(), 'did-quantum-interop-'))
const executable = join(temporaryDirectory, 'quantum-interop')

try {
  const build = spawnSync('swiftc', [
    'packages/swift/Sources/DID/crypto/ExperimentalQuantum.swift',
    'packages/swift/Sources/DID/crypto/BytesHexBase58.swift',
    'packages/swift/Sources/DID/jwt/Base64URL.swift',
    'scripts/test-quantum-native-interop.swift', '-o', executable
  ], { encoding: 'utf8' })
  if (build.error) throw build.error
  if (build.status !== 0) throw new Error(`Swift interop build failed: ${build.stderr}`)
  for (const backend of ['native', 'portable']) {
    const options = { backend }
    const identity = await QuantumIdentity.fromSeed(seed, options)
    assert.equal(identity.publicIdentity.did, fixture.did)
    const signature = await identity.sign(message)
    const envelope = await encryptQuantum(identity.publicIdentity, identity.publicIdentity.did, message, options)
    const result = spawnSync(executable, [], {
      input: JSON.stringify({ seed: Buffer.from(seed).toString('base64'), identity: identity.publicIdentity, signature, envelope }),
      encoding: 'utf8', maxBuffer: 1024 * 1024
    })
    if (result.error) throw result.error
    if (result.status !== 0) throw new Error(`Swift interop failed (${backend}): ${result.stderr}`)
    const output = JSON.parse(result.stdout)
    assert.equal(output.identity.did, identity.publicIdentity.did)
    assert.equal(output.identity.ed25519, identity.publicIdentity.ed25519)
    assert.equal(output.identity.mlDsa65, identity.publicIdentity.mlDsa65)
    assert.equal(output.identity.xWing, identity.publicIdentity.xWing)
    assert.equal(await verifyQuantumIdentity(output.identity, identity.publicIdentity.did, options), true)
    assert.equal(await verifyQuantumSignature(output.identity, identity.publicIdentity.did, message, output.signature, options), true)
    assert.deepEqual(await identity.decrypt(output.envelope), message)
    console.log(`Experimental profile (${backend}): deterministic identity, dual signatures and HPKE interoperate both ways`)
  }
} finally {
  if (existsSync(executable)) unlinkSync(executable)
  rmdirSync(temporaryDirectory)
}
