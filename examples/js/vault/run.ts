import { formatShamirVaultDemo, runShamirVaultDemo } from '../lib/shamir-vault.ts'

export async function runVaultDemo(): Promise<void> {
  const result = await runShamirVaultDemo()

  console.log('--- @local-hosting/did shamir vault demo ---')
  console.log('')
  console.log(formatShamirVaultDemo(result))

  if (!result.vaultOk) {
    throw new Error('Shamir vault round-trip failed')
  }
}

runVaultDemo().catch(err => {
  console.error(err)
  process.exit(1)
})
