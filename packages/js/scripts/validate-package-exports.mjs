#!/usr/bin/env node
import { readFileSync } from 'node:fs'
import { access } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(fileURLToPath(new URL('.', import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const exportsMap = pkg.exports ?? {}
const missing = []

for (const [subpath, target] of Object.entries(exportsMap)) {
  const entry =
    typeof target === 'string'
      ? target
      : target.import ?? target.default ?? target.types
  if (!entry || !entry.startsWith('./dist/')) continue
  const file = join(root, entry)
  try {
    await access(file)
  } catch {
    missing.push(`${subpath} -> ${entry}`)
  }
}

if (missing.length) {
  console.error('validate-package-exports: missing dist files:\n' + missing.join('\n'))
  process.exit(1)
}
console.log('validate-package-exports: ok')