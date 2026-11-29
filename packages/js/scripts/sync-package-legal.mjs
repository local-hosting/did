#!/usr/bin/env node
/** Copy repo-root LICENSE and CHANGELOG into packages/js for npm pack. */
import { copyFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = join(pkgRoot, '../..')

for (const name of ['LICENSE', 'CHANGELOG.md']) {
  copyFileSync(join(repoRoot, name), join(pkgRoot, name))
}