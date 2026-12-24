import {
  formatBip39Consistency,
  formatSharedKeyRoundTrip,
  runConsumerDemo
} from '../lib/consumer-demo.ts'
import { DEMO_MNEMONIC_24, DEMO_MNEMONIC_GOLDEN_USER_DID } from '../lib/demo-golden-mnemonic.ts'
import { generateMnemonic24, normalizeMnemonicPhrase } from '../lib/mnemonic-principal.ts'
import { mountShamirVaultPanel } from './vault-panel.ts'

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string): HTMLElementTagNameMap[K] {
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

function renderShell() {
  const app = document.getElementById('app')
  if (!app) throw new Error('missing #app')

  const header = el('header', 'page-header')
  const h1 = el('h1')
  h1.textContent = '@local-hosting/did — consumer demo'
  const subtitle = el('p', 'subtitle')
  subtitle.textContent =
    'BIP39 → entity-signing DID · display · shared-key AES · ES256K JWT · Shamir vault (published dist/)'
  header.append(h1, subtitle)

  const mnemonicCard = el('section', 'card')
  const mnemonicTitle = el('h3')
  mnemonicTitle.textContent = 'BIP39 recovery phrase (24 words)'
  const mnemonicHint = el('p', 'hint')
  mnemonicHint.textContent =
    'Default is public parity vector alpha. Generate a fresh 24-word phrase or edit manually, then Run demo (two derives, same DID).'
  const mnemonicInput = el('textarea', 'mnemonic-input')
  mnemonicInput.rows = 4
  mnemonicInput.spellcheck = false
  mnemonicInput.autocomplete = 'off'
  mnemonicInput.value = DEMO_MNEMONIC_24
  const mnemonicActions = el('div', 'actions')
  const generateMnemonicBtn = el('button', 'btn')
  generateMnemonicBtn.type = 'button'
  generateMnemonicBtn.textContent = 'Generate new 24 words'
  mnemonicActions.append(generateMnemonicBtn)
  mnemonicCard.append(mnemonicTitle, mnemonicHint, mnemonicInput, mnemonicActions)

  const bip39El = el('pre', 'output')
  bip39El.textContent = 'Consistency check output appears here after run.'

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
  const runBtn = el('button', 'btn btn-primary')
  runBtn.type = 'button'
  runBtn.textContent = 'Run demo'
  actions.append(runBtn)

  const statusEl = el('p')
  card.append(h3, fields, actions, statusEl)

  const bip39Card = el('section', 'card')
  const bip39Title = el('h3')
  bip39Title.textContent = 'Consistent DID from mnemonic'
  bip39Card.append(bip39Title, bip39El)

  const jwtEl = el('pre', 'output')
  jwtEl.textContent = 'JWT appears here after run.'

  const cryptoEl = el('pre', 'output')
  cryptoEl.textContent = 'Plaintext, SharedKeyCiphertext, and decrypted text appear here after run.'

  const jwtCard = el('section', 'card')
  const jwtTitle = el('h3')
  jwtTitle.textContent = 'JWT (ES256K)'
  jwtCard.append(jwtTitle, jwtEl)

  const cryptoCard = el('section', 'card')
  const cryptoTitle = el('h3')
  cryptoTitle.textContent = 'Shared-key crypto'
  cryptoCard.append(cryptoTitle, cryptoEl)

  app.append(header, mnemonicCard, card, bip39Card, jwtCard, cryptoCard)

  return {
    didEl,
    aliasEl,
    nameEl,
    colorSwatchEl,
    colorHexEl,
    jwtEl,
    cryptoEl,
    bip39El,
    mnemonicInput,
    generateMnemonicBtn,
    statusEl,
    runBtn
  }
}

const shell = renderShell()
const appRoot = document.getElementById('app')
if (!appRoot) throw new Error('missing #app')
mountShamirVaultPanel(appRoot, () => shell.mnemonicInput.value)

shell.generateMnemonicBtn.addEventListener('click', () => {
  shell.mnemonicInput.value = generateMnemonic24()
  shell.bip39El.textContent = 'New phrase generated — Run demo to derive DID.'
})

shell.runBtn.addEventListener('click', async () => {
  shell.runBtn.disabled = true
  shell.statusEl.textContent = 'Running…'
  shell.statusEl.className = ''
  try {
    const mnemonic = shell.mnemonicInput.value
    const useGolden = normalizeMnemonicPhrase(mnemonic) === normalizeMnemonicPhrase(DEMO_MNEMONIC_24)

    const result = await runConsumerDemo({
      audience: 'did-examples-browser',
      mnemonic,
      goldenUserDid: useGolden ? DEMO_MNEMONIC_GOLDEN_USER_DID : undefined
    })

    shell.didEl.textContent = result.principal.did
    shell.aliasEl.textContent = result.alias
    shell.nameEl.textContent = result.name
    shell.colorHexEl.textContent = result.color
    shell.colorSwatchEl.style.backgroundColor = result.color
    shell.bip39El.textContent = formatBip39Consistency({
      ...result,
      goldenDid: useGolden ? DEMO_MNEMONIC_GOLDEN_USER_DID : undefined
    })
    shell.jwtEl.textContent = result.jwt
    shell.cryptoEl.textContent = formatSharedKeyRoundTrip(result)

    const jwtOk = result.jwtValid
    const cryptoOk = result.sharedKeyRoundTripOk
    const bip39Ok = result.bip39DidConsistent && result.bip39GoldenDidMatch !== false

    if (jwtOk && cryptoOk && bip39Ok) {
      shell.statusEl.textContent = 'All checks ok (BIP39 + JWT + display + shared-key)'
      shell.statusEl.className = 'status-ok'
    } else {
      const parts: string[] = []
      if (!result.bip39DidConsistent) parts.push('BIP39 consistency failed')
      if (result.bip39GoldenDidMatch === false) parts.push('golden vector mismatch')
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