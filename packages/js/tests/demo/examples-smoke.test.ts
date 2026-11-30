import { execSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, it, expect } from 'vitest'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '../../../..')

describe('examples smoke', () => {
  it('identity CLI runs after build', () => {
    const out = execSync('node scripts/run-example.mjs examples/js/identity/run.ts', {
      cwd: repoRoot,
      encoding: 'utf8',
      env: { ...process.env }
    })
    expect(out).toContain('verify: ok')
    expect(out).toContain('consistent: ok')
    expect(out).toContain('golden vector: ok')
    expect(out).toContain('alias:')
    expect(out).toContain('color:')
    expect(out).toContain('plaintext:')
    expect(out).toContain('decrypted:')
    expect(out).toContain('round-trip: ok')
  })

  it('browser demo entry files exist', () => {
    const browserRoot = join(repoRoot, 'examples/js/browser')
    expect(existsSync(join(browserRoot, 'index.html'))).toBe(true)
    expect(existsSync(join(browserRoot, 'main.ts'))).toBe(true)
    expect(existsSync(join(browserRoot, 'vite.config.ts'))).toBe(true)
  })
})