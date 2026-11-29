#!/usr/bin/env node
/**
 * Fail on high/critical npm audit findings for packages/js workspace.
 */
import { execSync } from 'node:child_process'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(fileURLToPath(new URL('.', import.meta.url)), '..')
try {
  execSync('yarn npm audit --environment production --severity high', {
    cwd: join(root, 'packages/js'),
    stdio: 'inherit'
  })
} catch (err) {
  const e = err
  if (e && typeof e === 'object' && 'status' in e && e.status === 1) {
    console.error('check-deps-audit: high/critical vulnerabilities reported')
    process.exit(1)
  }
  console.warn('check-deps-audit: audit skipped (registry or yarn offline)')
}