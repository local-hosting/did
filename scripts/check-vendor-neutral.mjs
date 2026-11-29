#!/usr/bin/env node
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runVendorNeutralScan } from './vn-scan-lib.mjs'

const root = join(fileURLToPath(new URL('.', import.meta.url)), '..')
const hits = runVendorNeutralScan({
  root,
  skipRelPrefixes: ['vectors', 'packages/swift/Tests/DidTests/Resources'],
  skipFiles: new Set([
    'scripts/check-vendor-neutral.mjs',
    'scripts/vn-scan-lib.mjs',
  ])
})
if (hits.length) {
  console.error(`check-vendor-neutral failed (${hits.length}):`)
  for (const h of hits) {
    console.error(h)
  }
  process.exit(1)
}
console.log('check-vendor-neutral: ok')