import { createRequire } from 'node:module'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { build } from 'vite'
import { describe, expect, it } from 'vitest'

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const require = createRequire(join(pkgRoot, 'package.json'))
const bufferEntry = require.resolve('buffer/')

describe('browser Rollup graph (published dist)', () => {
  it('bundles crypto entry without node:buffer externals errors', async () => {
    const outDir = mkdtempSync(join(tmpdir(), 'did-browser-rollup-'))
    const entry = join(pkgRoot, 'tests/build/fixtures/crypto-browser-entry.ts')
    try {
      await build({
        root: pkgRoot,
        logLevel: 'error',
        build: {
          lib: {
            entry,
            formats: ['es'],
            fileName: 'bundle'
          },
          outDir,
          emptyOutDir: true,
          rollupOptions: {
            external: () => false
          }
        },
        resolve: {
          alias: {
            buffer: bufferEntry
          }
        }
      })
      const bundle = readFileSync(join(outDir, 'bundle.js'), 'utf8')
      expect(bundle).not.toMatch(/node:buffer/)
      expect(bundle.length).toBeGreaterThan(100)
    } finally {
      rmSync(outDir, { recursive: true, force: true })
    }
  })
})