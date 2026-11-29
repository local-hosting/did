import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { build } from 'vite'
import { describe, expect, it } from 'vitest'

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

async function expectDistRollsUpWithoutNodeBuffer(entry: string): Promise<void> {
  const outDir = mkdtempSync(join(tmpdir(), 'did-browser-rollup-'))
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
      }
    })
    const bundle = readFileSync(join(outDir, 'bundle.js'), 'utf8')
    expect(bundle).not.toMatch(/node:buffer/)
    expect(bundle).not.toMatch(/from ['"]buffer['"]/)
    expect(bundle.length).toBeGreaterThan(100)
  } finally {
    rmSync(outDir, { recursive: true, force: true })
  }
}

describe('browser Rollup graph (published dist)', () => {
  it('bundles crypto entry without node:buffer externals errors', async () => {
    await expectDistRollsUpWithoutNodeBuffer(join(pkgRoot, 'tests/build/fixtures/crypto-browser-entry.ts'))
  })

  it('bundles jwt entry without node:buffer externals errors', async () => {
    await expectDistRollsUpWithoutNodeBuffer(join(pkgRoot, 'tests/build/fixtures/jwt-browser-entry.ts'))
  })
})