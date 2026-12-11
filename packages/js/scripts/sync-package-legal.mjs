#!/usr/bin/env node
/** Copy repo-root LICENSE into packages/js for npm pack. */
import { copyFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pkgRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = join(pkgRoot, '../..')

copyFileSync(join(repoRoot, 'LICENSE'), join(pkgRoot, 'LICENSE'))
