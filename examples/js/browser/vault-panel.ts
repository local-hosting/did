import {
  decodeShare,
  formatStoredShare,
  parseStoredShare,
  restorePrincipalFromShares,
  splitSigningKey,
  VAULT_HOLDERS,
  VAULT_SHARE_COUNT,
  VAULT_THRESHOLD
} from '../lib/shamir-vault.ts'
import { createSigningPrincipalFromMnemonic } from '../lib/mnemonic-principal.ts'
import {
  clearSessionShare,
  clearVaultHolders,
  getIndexedShare,
  getSessionShare,
  readVaultHolderStatus,
  storeVaultShares
} from './vault-storage.ts'

type VaultShell = {
  holdersEl: HTMLElement
  recoveryOut: HTMLTextAreaElement
  recoveryIn: HTMLTextAreaElement
  resultEl: HTMLElement
  statusEl: HTMLElement
  splitBtn: HTMLButtonElement
  unlockStoredBtn: HTMLButtonElement
  dropSessionBtn: HTMLButtonElement
  unlockRecoveryBtn: HTMLButtonElement
  oneShareBtn: HTMLButtonElement
  clearBtn: HTMLButtonElement
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (className) node.className = className
  return node
}

function setStatus(node: HTMLElement, text: string, ok: boolean | null): void {
  node.textContent = text
  node.className = ok === null ? '' : ok ? 'status-ok' : 'status-err'
}

function vaultButtons(shell: VaultShell): HTMLButtonElement[] {
  return [
    shell.splitBtn,
    shell.unlockStoredBtn,
    shell.dropSessionBtn,
    shell.unlockRecoveryBtn,
    shell.oneShareBtn,
    shell.clearBtn
  ]
}

async function formatHolderStatus(recoveryVisible: boolean): Promise<string> {
  const holders = await readVaultHolderStatus()
  return [
    `policy: ${VAULT_THRESHOLD}-of-${VAULT_SHARE_COUNT}`,
    `share 1 (${VAULT_HOLDERS[1]}): ${holders.indexedDb ? 'present' : 'missing'}`,
    `share 2 (${VAULT_HOLDERS[2]}): ${holders.session ? 'present' : 'missing'}`,
    `share 3 (${VAULT_HOLDERS[3]}): ${recoveryVisible ? 'shown once — copy it out' : 'not stored by this page'}`
  ].join('\n')
}

function renderVaultCard(): { card: HTMLElement; shell: VaultShell } {
  const card = el('section', 'card')
  const title = el('h3')
  title.textContent = 'Shamir vault (2-of-3)'
  const hint = el('p', 'hint')
  hint.textContent =
    'Split the signing key from the mnemonic above. Share 1 stays in IndexedDB, share 2 in sessionStorage, and share 3 is a recovery copy you keep. Any two shares restore the same DID. One share fails closed. This demo shows holder split across browser stores; copies that live in one origin can still be read together if that origin is compromised.'

  const holdersEl = el('pre', 'output')
  holdersEl.textContent = 'Holder status appears here.'

  const recoveryOut = el('textarea', 'share-input')
  recoveryOut.rows = 5
  recoveryOut.readOnly = true
  recoveryOut.spellcheck = false
  recoveryOut.placeholder = 'Recovery share JSON appears here after Split & store.'

  const recoveryIn = el('textarea', 'share-input')
  recoveryIn.rows = 5
  recoveryIn.spellcheck = false
  recoveryIn.placeholder = 'Paste recovery share JSON to unlock with IndexedDB + recovery.'

  const actions = el('div', 'actions')
  const splitBtn = el('button', 'btn btn-primary')
  splitBtn.type = 'button'
  splitBtn.textContent = 'Split & store'
  const unlockStoredBtn = el('button', 'btn')
  unlockStoredBtn.type = 'button'
  unlockStoredBtn.textContent = 'Unlock IndexedDB + session'
  const dropSessionBtn = el('button', 'btn')
  dropSessionBtn.type = 'button'
  dropSessionBtn.textContent = 'Drop session share'
  const unlockRecoveryBtn = el('button', 'btn')
  unlockRecoveryBtn.type = 'button'
  unlockRecoveryBtn.textContent = 'Unlock IndexedDB + recovery'
  const oneShareBtn = el('button', 'btn')
  oneShareBtn.type = 'button'
  oneShareBtn.textContent = 'Try one share'
  const clearBtn = el('button', 'btn')
  clearBtn.type = 'button'
  clearBtn.textContent = 'Clear vault'
  actions.append(splitBtn, unlockStoredBtn, dropSessionBtn, unlockRecoveryBtn, oneShareBtn, clearBtn)

  const resultEl = el('pre', 'output')
  resultEl.textContent = 'Unlock output appears here.'
  const statusEl = el('p')

  card.append(title, hint, holdersEl, recoveryOut, recoveryIn, actions, resultEl, statusEl)
  return {
    card,
    shell: {
      holdersEl,
      recoveryOut,
      recoveryIn,
      resultEl,
      statusEl,
      splitBtn,
      unlockStoredBtn,
      dropSessionBtn,
      unlockRecoveryBtn,
      oneShareBtn,
      clearBtn
    }
  }
}

function bindVaultActions(shell: VaultShell, readMnemonic: () => string): void {
  const refreshHolders = async (recoveryVisible: boolean) => {
    shell.holdersEl.textContent = await formatHolderStatus(recoveryVisible)
  }

  const withBusy = async (work: () => Promise<void>) => {
    for (const button of vaultButtons(shell)) button.disabled = true
    try {
      await work()
    } catch (err) {
      setStatus(shell.statusEl, err instanceof Error ? err.message : String(err), false)
    } finally {
      for (const button of vaultButtons(shell)) button.disabled = false
    }
  }

  void refreshHolders(false)

  shell.splitBtn.addEventListener('click', () => {
    void withBusy(async () => {
      const principal = await createSigningPrincipalFromMnemonic(readMnemonic(), 'user')
      const shares = splitSigningKey(principal)
      const recovery = await storeVaultShares(shares)
      shell.recoveryOut.value = formatStoredShare(recovery)
      shell.recoveryIn.value = ''
      shell.resultEl.textContent = `split did: ${principal.did}\nfull signing key wiped from vault memory`
      await refreshHolders(true)
      setStatus(shell.statusEl, 'Shares stored. Copy the recovery share before you drop sessionStorage.', true)
    })
  })

  shell.unlockStoredBtn.addEventListener('click', () => {
    void withBusy(async () => {
      const indexed = await getIndexedShare()
      const session = getSessionShare()
      if (!indexed || !session) throw new Error('Need IndexedDB share 1 and session share 2')
      const restored = await restorePrincipalFromShares([indexed, session])
      shell.resultEl.textContent = `unlocked with shares 1+2\ndid: ${restored.did}`
      await refreshHolders(shell.recoveryOut.value.length > 0)
      setStatus(shell.statusEl, 'Unlock ok (IndexedDB + session)', true)
    })
  })

  shell.dropSessionBtn.addEventListener('click', () => {
    void withBusy(async () => {
      clearSessionShare()
      await refreshHolders(shell.recoveryOut.value.length > 0)
      shell.resultEl.textContent = 'session share dropped — unlock now needs the recovery copy'
      setStatus(shell.statusEl, 'Session share cleared', true)
    })
  })

  shell.unlockRecoveryBtn.addEventListener('click', () => {
    void withBusy(async () => {
      const indexed = await getIndexedShare()
      if (!indexed) throw new Error('Need IndexedDB share 1')
      const recovery = decodeShare(parseStoredShare(shell.recoveryIn.value))
      const restored = await restorePrincipalFromShares([indexed, recovery])
      shell.resultEl.textContent = `unlocked with shares 1+${recovery.index}\ndid: ${restored.did}`
      await refreshHolders(shell.recoveryOut.value.length > 0)
      setStatus(shell.statusEl, 'Unlock ok (IndexedDB + recovery)', true)
    })
  })

  shell.oneShareBtn.addEventListener('click', () => {
    void withBusy(async () => {
      const indexed = await getIndexedShare()
      if (!indexed) throw new Error('Need IndexedDB share 1')
      try {
        await restorePrincipalFromShares([indexed])
        throw new Error('One share reconstructed the key — threshold check failed')
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        if (/threshold check failed/.test(message)) throw err
        if (!/threshold/i.test(message)) throw err
        shell.resultEl.textContent = `one share rejected: ${message}`
        setStatus(shell.statusEl, 'One share failed closed', true)
      }
    })
  })

  shell.clearBtn.addEventListener('click', () => {
    void withBusy(async () => {
      await clearVaultHolders()
      shell.recoveryOut.value = ''
      shell.recoveryIn.value = ''
      shell.resultEl.textContent = 'Vault holders cleared.'
      await refreshHolders(false)
      setStatus(shell.statusEl, 'Vault cleared', true)
    })
  })
}

export function mountShamirVaultPanel(app: HTMLElement, readMnemonic: () => string): void {
  const { card, shell } = renderVaultCard()
  app.append(card)
  bindVaultActions(shell, readMnemonic)
}
