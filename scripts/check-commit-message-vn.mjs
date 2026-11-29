#!/usr/bin/env node
/**
 * Validate a git commit message (stdin or argv) for vendor-neutral wording.
 * Used by .githooks/commit-msg and optional CI.
 */
import { readFileSync } from 'node:fs'
import { vendorNeutralCommitMessageViolations } from './vn-scan-lib.mjs'

const message =
  process.argv[2] ??
  (process.stdin.isTTY ? '' : readFileSync(0, 'utf8'))

const hits = vendorNeutralCommitMessageViolations(message)
if (hits.length) {
  console.error('commit message failed vendor-neutral check:')
  for (const h of hits) {
    console.error(`  ${h}`)
  }
  console.error('Avoid product names (e.g. downstream app repos) in commit subjects and bodies.')
  process.exit(1)
}
console.log('check-commit-message-vn: ok')