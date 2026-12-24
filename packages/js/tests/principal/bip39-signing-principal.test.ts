import { describe, expect, it } from 'vitest'
import vectors from '../../../../vectors/crypto-parity.vectors.json' with { type: 'json' }
import { mnemonicToSeed } from '../../src/crypto/bip39.js'
import { createSigningPrincipalFromSeed } from '../../src/principal/signing-principal.js'

const ALPHA = vectors.identities.find(row => row.id === 'alpha')
if (!ALPHA) {
  throw new Error('bip39-signing-principal: missing alpha identity row in vectors')
}

describe('BIP39 → signing principal', () => {
  it('derives the same user DID on repeated loads when caller chooses user', async () => {
    const seed = mnemonicToSeed(ALPHA.mnemonic)
    const first = await createSigningPrincipalFromSeed(seed, 'user')
    const second = await createSigningPrincipalFromSeed(seed, 'user')
    expect(first.did).toBe(second.did)
    expect(first.did).toBe(ALPHA.did)
  })

  it('matches golden private/public material for alpha', async () => {
    const seed = mnemonicToSeed(ALPHA.mnemonic)
    const principal = await createSigningPrincipalFromSeed(seed, 'user')
    expect(principal.privateKey.toHex()).toBe(ALPHA.privateKeyHex)
    expect(principal.publicKey.toHex()).toBe(ALPHA.publicKeyHex)
  })

  it('same mnemonic yields distinct DIDs when caller chooses distinct registered kinds', async () => {
    const seed = mnemonicToSeed(ALPHA.mnemonic)
    const user = await createSigningPrincipalFromSeed(seed, 'user')
    const worker = await createSigningPrincipalFromSeed(seed, 'worker')
    expect(user.did).toBe(ALPHA.did)
    expect(user.did).not.toBe(worker.did)
    expect(worker.did).toMatch(/^did:worker:z/)
  })
})