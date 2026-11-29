#!/usr/bin/env node
/** Fail when published `dist/` still imports `node:buffer` (breaks browser Rollup graphs). */
import { readdirSync, readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const dist = join(root, 'dist')

function walk(dir) {
  const out = []
  for (const name of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, name.name)
    if (name.isDirectory()) out.push(...walk(p))
    else if (name.name.endsWith('.js')) out.push(p)
  }
  return out
}

const hits = []
for (const file of walk(dist)) {
  const text = readFileSync(file, 'utf8')
  if (text.includes("from 'node:buffer'") || text.includes('from "node:buffer"')) {
    hits.push(file.slice(root.length + 1))
  }
}

if (hits.length > 0) {
  console.error('[check-dist-no-node-buffer] dist must not import node:buffer:\n')
  for (const h of hits) console.error(`  - ${h}`)
  process.exit(1)
}

console.log('[check-dist-no-node-buffer] ok')
