#!/usr/bin/env node
/**
 * Fail when `npm pack` would ship source, tests, or tooling outside dist + whitelisted docs.
 */
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')

const FORBIDDEN = [
  /(^|\/)tests?\//i,
  /(^|\/)__tests__\//i,
  /(^|\/)src\//,
  /\.test\.(mjs|cjs|js|ts)$/i,
  /^scripts\//i,
  /vitest\.config/i,
  /^tsconfig.*\.json$/i,
]

const ALLOWED_ROOT = new Set([
  'README.md',
  'LICENSE',
  'package.json',
])

function main() {
  const sync = spawnSync('node', ['scripts/sync-package-legal.mjs'], {
    cwd: root,
    stdio: 'inherit',
  })
  if ((sync.status ?? 1) !== 0) process.exit(sync.status ?? 1)

  const result = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: process.env,
  })
  if ((result.status ?? 1) !== 0) {
    console.error(result.stderr ?? result.stdout)
    process.exit(result.status ?? 1)
  }
  const stdout = result.stdout.trim()
  const jsonBlock = stdout.match(/(\[[\s\S]*\]|\{[\s\S]*\})\s*$/)
  if (!jsonBlock) {
    console.error('[check-publish-pack] npm pack --json produced no JSON payload')
    console.error(stdout.slice(0, 500))
    process.exit(1)
  }
  const parsed = JSON.parse(jsonBlock[1])
  const entry = Array.isArray(parsed)
    ? parsed[0]
  : parsed['@local-hosting/did'] ?? Object.values(parsed)[0]
  const files = entry?.files?.map((f) => f.path ?? f) ?? []
  if (files.length === 0) {
    console.error('[check-publish-pack] npm pack listed no files (unexpected)')
    process.exit(1)
  }
  if (!files.includes('dist/cli.js')) {
    console.error('[check-publish-pack] CLI executable is missing from the package')
    process.exit(1)
  }
  const cli = spawnSync(process.execPath, ['dist/cli.js', '--help'], {
    cwd: root,
    encoding: 'utf8',
  })
  if (cli.status !== 0 || !cli.stdout.includes('did quantum verify-signature')) {
    console.error('[check-publish-pack] CLI executable did not run successfully')
    process.exit(1)
  }
  const violations = []
  for (const rel of files) {
    if (ALLOWED_ROOT.has(rel)) continue
    if (rel.startsWith('dist/')) continue
    if (FORBIDDEN.some((re) => re.test(rel))) {
      violations.push(rel)
      continue
    }
    if (!rel.startsWith('dist/')) {
      violations.push(rel)
    }
  }
  if (violations.length > 0) {
    console.error('[check-publish-pack] npm pack would include non-dist artifacts:\n')
    for (const v of violations) console.error(`  - ${v}`)
    process.exit(1)
  }
  console.log(`[check-publish-pack] ok (${files.length} files, dist-only)`)
}

main()