import { createSigningPrincipalFromSeed } from '@local-hosting/did/principal'
import { JWTUtils } from '@local-hosting/did/jwt'

import { jwtSignerFromPrincipal, jwtVerifierFromPrincipal } from '../lib/jwt-from-principal.ts'

function randomSeed(): Uint8Array {
  const seed = new Uint8Array(32)
  crypto.getRandomValues(seed)
  return seed
}

function el(tag: string, className?: string): HTMLElement {
  const node = document.createElement(tag)
  if (className) node.className = className
  return node
}

async function runDemo(): Promise<{
  principal: Awaited<ReturnType<typeof createSigningPrincipalFromSeed>>
  jwt: string
  result: Awaited<ReturnType<typeof JWTUtils.verifyJWT>>
}> {
  const seed = randomSeed()
  const principal = await createSigningPrincipalFromSeed(seed, 'user')
  const signer = jwtSignerFromPrincipal(principal)
  const verifier = jwtVerifierFromPrincipal(principal)

  const jwt = await JWTUtils.createJWT(
    {
      subject: principal.did,
      audience: 'did-examples-browser',
      expiresIn: '1h',
      claims: { surface: 'browser' }
    },
    signer
  )

  const result = await JWTUtils.verifyJWT(jwt, verifier)

  return { principal, jwt, result }
}

function renderShell(): {
  didEl: HTMLElement
  outputEl: HTMLPreElement
  statusEl: HTMLElement
  runBtn: HTMLButtonElement
} {
  const app = document.getElementById('app')
  if (!app) throw new Error('missing #app')

  const header = el('header', 'page-header')
  const h1 = el('h1')
  h1.textContent = 'Entity signing — DID demo'
  const subtitle = el('p', 'subtitle')
  subtitle.textContent = '@local-hosting/did · secp256k1 · ES256K JWT'
  header.append(h1, subtitle)

  const card = el('section', 'card')
  const h3 = el('h3')
  h3.textContent = 'Signing principal'
  const didEl = el('p', 'did-line')
  didEl.textContent = '—'
  const actions = el('div', 'actions')
  const runBtn = el('button', 'btn btn-primary') as HTMLButtonElement
  runBtn.type = 'button'
  runBtn.textContent = 'Run demo'
  actions.append(runBtn)

  const statusEl = el('p')
  const outputEl = el('pre', 'output') as HTMLPreElement
  outputEl.textContent = 'Click Run demo to mint and verify a JWT.'

  card.append(h3, didEl, actions, statusEl, outputEl)
  app.append(header, card)

  return { didEl, outputEl, statusEl, runBtn }
}

const { didEl, outputEl, statusEl, runBtn } = renderShell()

runBtn.addEventListener('click', async () => {
  runBtn.disabled = true
  statusEl.textContent = 'Running…'
  statusEl.className = ''
  try {
    const { principal, jwt, result } = await runDemo()
    didEl.textContent = principal.did
    outputEl.textContent = jwt
    if (result.valid) {
      statusEl.textContent = 'Verify: ok (ES256K)'
      statusEl.className = 'status-ok'
    } else {
      statusEl.textContent = `Verify failed: ${result.error ?? 'unknown'}`
      statusEl.className = 'status-err'
    }
  } catch (err) {
    statusEl.textContent = err instanceof Error ? err.message : String(err)
    statusEl.className = 'status-err'
  } finally {
    runBtn.disabled = false
  }
})