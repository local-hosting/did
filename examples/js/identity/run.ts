import { randomBytes } from 'node:crypto'

import { formatSharedKeyRoundTrip, runConsumerDemo } from '../lib/consumer-demo.ts'

export async function runIdentityDemo(): Promise<void> {
  const result = await runConsumerDemo({
    audience: 'did-examples',
    seed: randomBytes(32)
  })

  console.log('--- @local-hosting/did consumer demo ---')
  console.log('did:', result.principal.did)
  console.log('alias:', result.alias)
  console.log('name:', result.name)
  console.log('color:', result.color)
  console.log('jwt:', result.jwt.slice(0, 48) + '…')
  console.log('verify:', result.jwtValid ? 'ok' : 'failed')
  console.log('')
  console.log(formatSharedKeyRoundTrip(result))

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