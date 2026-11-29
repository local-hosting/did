#!/usr/bin/env node
/**
 * Run TypeScript examples with tsx (workspace @local-hosting/did → packages/js).
 */
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const require = createRequire(resolve(root, 'package.json'))

const entry = process.argv[2]
if (!entry) {
  console.error('Usage: node scripts/run-example.mjs <entry.ts> [...args]')
  process.exit(1)
}

const tsxCli = require.resolve('tsx/cli')
const entryPath = resolve(root, entry)

const result = spawnSync(process.execPath, [tsxCli, entryPath, ...process.argv.slice(3)], {
  cwd: root,
  stdio: 'inherit',
  env: { ...process.env }
})

process.exit(result.status ?? 1)