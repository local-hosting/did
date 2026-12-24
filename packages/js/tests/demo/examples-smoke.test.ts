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

  it('shamir vault CLI restores 2-of-3 and rejects one share', () => {
    const out = execSync('node scripts/run-example.mjs examples/js/vault/run.ts', {
      cwd: repoRoot,
      encoding: 'utf8',
      env: { ...process.env }
    })
    expect(out).toContain('split: 2-of-3')
    expect(out).toContain('combine 1+2: ok')
    expect(out).toContain('combine 1+3: ok')
    expect(out).toContain('combine 2+3: ok')
    expect(out).toContain('one share: rejected')
    expect(out).toContain('duplicate share: rejected')
    expect(out).toContain('vault: ok')
  })

  it('browser demo entry files exist', () => {
    const browserRoot = join(repoRoot, 'examples/js/browser')
    expect(existsSync(join(browserRoot, 'index.html'))).toBe(true)
    expect(existsSync(join(browserRoot, 'main.ts'))).toBe(true)
    expect(existsSync(join(browserRoot, 'vault-panel.ts'))).toBe(true)
    expect(existsSync(join(browserRoot, 'vault-storage.ts'))).toBe(true)
    expect(existsSync(join(browserRoot, 'vite.config.ts'))).toBe(true)
    expect(existsSync(join(repoRoot, 'examples/js/vault/run.ts'))).toBe(true)
  })
})
