import { formatSharedKeyRoundTrip, runConsumerDemo } from '../lib/consumer-demo.ts'

function el(tag: string, className?: string): HTMLElement {
  const node = document.createElement(tag)
  if (className) node.className = className
  return node
}

function fieldRow(label: string, valueEl: HTMLElement): HTMLElement {
  const row = el('div', 'field-row')
  const dt = el('span', 'field-label')
  dt.textContent = label
  row.append(dt, valueEl)
  return row
}

function renderShell(): {
  didEl: HTMLElement
  aliasEl: HTMLElement
  nameEl: HTMLElement
  colorSwatchEl: HTMLElement
  colorHexEl: HTMLElement
  jwtEl: HTMLPreElement
  cryptoEl: HTMLPreElement
  statusEl: HTMLElement
  runBtn: HTMLButtonElement
} {
  const app = document.getElementById('app')
  if (!app) throw new Error('missing #app')

  const header = el('header', 'page-header')
  const h1 = el('h1')
  h1.textContent = '@local-hosting/did — consumer demo'
  const subtitle = el('p', 'subtitle')
  subtitle.textContent = 'Entity signing · display · shared-key AES · ES256K JWT (published dist/)'
  header.append(h1, subtitle)

  const card = el('section', 'card')
  const h3 = el('h3')
  h3.textContent = 'Signing principal & display'

  const didEl = el('p', 'did-line')
  didEl.textContent = '—'
  const aliasEl = el('span', 'mono')
  aliasEl.textContent = '—'
  const nameEl = el('span', 'mono')
  nameEl.textContent = '—'
  const colorSwatchEl = el('span', 'color-swatch')
  const colorHexEl = el('span', 'mono')
  colorHexEl.textContent = '—'
  const colorField = el('span', 'color-field')
  colorField.append(colorSwatchEl, document.createTextNode(' '), colorHexEl)

  const fields = el('div', 'fields')
  fields.append(
    fieldRow('DID', didEl),
    fieldRow('Alias', aliasEl),
    fieldRow('Name', nameEl),
    fieldRow('Color', colorField)
  )

  const actions = el('div', 'actions')
  const runBtn = el('button', 'btn btn-primary') as HTMLButtonElement
  runBtn.type = 'button'
  runBtn.textContent = 'Run demo'
  actions.append(runBtn)

  const statusEl = el('p')
  const jwtEl = el('pre', 'output') as HTMLPreElement
  jwtEl.textContent = 'JWT appears here after run.'
  const cryptoEl = el('pre', 'output') as HTMLPreElement
  cryptoEl.textContent = 'Plaintext, SharedKeyCiphertext, and decrypted text appear here after run.'

  card.append(h3, fields, actions, statusEl)

  const jwtCard = el('section', 'card')
  const jwtTitle = el('h3')
  jwtTitle.textContent = 'JWT (ES256K)'
  jwtCard.append(jwtTitle, jwtEl)

  const cryptoCard = el('section', 'card')
  const cryptoTitle = el('h3')
  cryptoTitle.textContent = 'Shared-key crypto'
  cryptoCard.append(cryptoTitle, cryptoEl)

  app.append(header, card, jwtCard, cryptoCard)

  return {
    didEl,
    aliasEl,
    nameEl,
    colorSwatchEl,
    colorHexEl,
    jwtEl,
    cryptoEl,
    statusEl,
    runBtn
  }
}

const shell = renderShell()

shell.runBtn.addEventListener('click', async () => {
  shell.runBtn.disabled = true
  shell.statusEl.textContent = 'Running…'
  shell.statusEl.className = ''
  try {
    const result = await runConsumerDemo({ audience: 'did-examples-browser' })
    shell.didEl.textContent = result.principal.did
    shell.aliasEl.textContent = result.alias
    shell.nameEl.textContent = result.name
    shell.colorHexEl.textContent = result.color
    shell.colorSwatchEl.style.backgroundColor = result.color
    shell.jwtEl.textContent = result.jwt
    shell.cryptoEl.textContent = formatSharedKeyRoundTrip(result)

    const jwtOk = result.jwtValid
    const cryptoOk = result.sharedKeyRoundTripOk
    if (jwtOk && cryptoOk) {
      shell.statusEl.textContent = 'All checks ok (JWT + display + shared-key)'
      shell.statusEl.className = 'status-ok'
    } else {
      const parts: string[] = []
      if (!jwtOk) parts.push('JWT verify failed')
      if (!cryptoOk) parts.push('shared-key round-trip failed')
      shell.statusEl.textContent = parts.join('; ')
      shell.statusEl.className = 'status-err'
    }
  } catch (err) {
    shell.statusEl.textContent = err instanceof Error ? err.message : String(err)
    shell.statusEl.className = 'status-err'
  } finally {
    shell.runBtn.disabled = false
  }
})