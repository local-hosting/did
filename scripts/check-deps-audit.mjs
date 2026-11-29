#!/usr/bin/env node
/**
 * Fail on high/critical npm audit findings for packages/js workspace.
 * Fail closed on unexpected audit errors unless SKIP_DEPS_AUDIT=1 (local offline opt-out).
 */
import { execSync } from 'node:child_process'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(fileURLToPath(new URL('.', import.meta.url)), '..')

if (process.env.SKIP_DEPS_AUDIT === '1') {
  console.warn('check-deps-audit: skipped (SKIP_DEPS_AUDIT=1)')
  process.exit(0)
}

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
  const detail = e instanceof Error ? e.message : String(e)
  console.error(`check-deps-audit: audit failed (registry/offline/error): ${detail}`)
  console.error('check-deps-audit: set SKIP_DEPS_AUDIT=1 to skip locally when offline')
  process.exit(1)
}
