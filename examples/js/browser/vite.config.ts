import { defineConfig } from 'vite'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const examplesBrowser = dirname(fileURLToPath(import.meta.url))
const pkgRoot = resolve(examplesBrowser, '../../../packages/js')

function distEntry(...parts: string[]): string {
  return resolve(pkgRoot, 'dist', ...parts)
}

export default defineConfig({
  root: examplesBrowser,
  resolve: {
    alias: [
      { find: '@local-hosting/did/jwt', replacement: distEntry('jwt', 'index.js') },
      { find: '@local-hosting/did/principal', replacement: distEntry('principal', 'index.js') },
      { find: '@local-hosting/did/crypto', replacement: distEntry('crypto', 'index.js') },
      { find: '@local-hosting/did/display', replacement: distEntry('display', 'index.js') },
      { find: '@local-hosting/did', replacement: distEntry('index.js') }
    ]
  },
  server: {
    port: 5179,
    strictPort: true
  },
  build: {
    outDir: resolve(examplesBrowser, 'dist'),
    emptyOutDir: true
  }
})