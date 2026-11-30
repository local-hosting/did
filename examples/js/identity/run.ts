import {
  formatBip39Consistency,
  formatSharedKeyRoundTrip,
  runConsumerDemo
} from '../lib/consumer-demo.ts'
import { DEMO_MNEMONIC_GOLDEN_USER_DID } from '../lib/demo-golden-mnemonic.ts'

export async function runIdentityDemo(): Promise<void> {
  const result = await runConsumerDemo({
    audience: 'did-examples',
    goldenUserDid: DEMO_MNEMONIC_GOLDEN_USER_DID
  })

  console.log('--- @local-hosting/did consumer demo ---')
  console.log('')
  console.log(formatBip39Consistency({ ...result, goldenDid: DEMO_MNEMONIC_GOLDEN_USER_DID }))
  console.log('')
  console.log('alias:', result.alias)
  console.log('name:', result.name)
  console.log('color:', result.color)
  console.log('jwt:', result.jwt.slice(0, 48) + '…')
  console.log('verify:', result.jwtValid ? 'ok' : 'failed')
  console.log('')
  console.log(formatSharedKeyRoundTrip(result))

  if (!result.bip39DidConsistent) {
    throw new Error('BIP39 DID consistency check failed')
  }
  if (result.bip39GoldenDidMatch === false) {
    throw new Error('BIP39 DID does not match golden parity vector')
  }
  if (!result.jwtValid) {
    throw new Error('JWT verification failed')
  }
  if (!result.sharedKeyRoundTripOk) {
    throw new Error('shared-key round-trip failed')
  }
}

runIdentityDemo().catch(err => {
  console.error(err)
  process.exit(1)
})