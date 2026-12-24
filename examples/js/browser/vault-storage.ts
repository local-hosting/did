import type { ShamirShare } from '@local-hosting/did/crypto'

import {
  decodeShare,
  encodeShare,
  parseStoredShare,
  type StoredShamirShare
} from '../lib/shamir-vault.ts'

const DB_NAME = 'did-examples-shamir-vault'
const STORE_NAME = 'shares'
const INDEXED_SHARE_KEY = 'share-1'
const SESSION_SHARE_KEY = 'did-examples-shamir-share-2'

export type VaultHolderStatus = {
  indexedDb: StoredShamirShare | null
  session: StoredShamirShare | null
}

function openVaultDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1)
    request.onupgradeneeded = () => {
      const db = request.result
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME)
      }
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('IndexedDB open failed'))
  })
}

function idbRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('IndexedDB request failed'))
  })
}

export async function putIndexedShare(share: ShamirShare): Promise<void> {
  const db = await openVaultDb()
  try {
    const tx = db.transaction(STORE_NAME, 'readwrite')
    await idbRequest(tx.objectStore(STORE_NAME).put(encodeShare(share), INDEXED_SHARE_KEY))
  } finally {
    db.close()
  }
}

export async function getIndexedShare(): Promise<ShamirShare | null> {
  const db = await openVaultDb()
  try {
    const tx = db.transaction(STORE_NAME, 'readonly')
    const stored = await idbRequest(tx.objectStore(STORE_NAME).get(INDEXED_SHARE_KEY))
    if (stored === undefined) return null
    return decodeShare(stored as StoredShamirShare)
  } finally {
    db.close()
  }
}

export async function clearIndexedShare(): Promise<void> {
  const db = await openVaultDb()
  try {
    const tx = db.transaction(STORE_NAME, 'readwrite')
    await idbRequest(tx.objectStore(STORE_NAME).delete(INDEXED_SHARE_KEY))
  } finally {
    db.close()
  }
}

export function putSessionShare(share: ShamirShare): void {
  sessionStorage.setItem(SESSION_SHARE_KEY, JSON.stringify(encodeShare(share)))
}

export function getSessionShare(): ShamirShare | null {
  const raw = sessionStorage.getItem(SESSION_SHARE_KEY)
  if (!raw) return null
  return decodeShare(parseStoredShare(raw))
}

export function clearSessionShare(): void {
  sessionStorage.removeItem(SESSION_SHARE_KEY)
}

export async function readVaultHolderStatus(): Promise<VaultHolderStatus> {
  const indexed = await getIndexedShare()
  const session = getSessionShare()
  return {
    indexedDb: indexed ? encodeShare(indexed) : null,
    session: session ? encodeShare(session) : null
  }
}

export async function storeVaultShares(shares: readonly ShamirShare[]): Promise<ShamirShare> {
  const indexed = shares.find(share => share.index === 1)
  const session = shares.find(share => share.index === 2)
  const recovery = shares.find(share => share.index === 3)
  if (!indexed || !session || !recovery) {
    throw new Error('Vault split must produce shares 1, 2, and 3')
  }
  await putIndexedShare(indexed)
  putSessionShare(session)
  return recovery
}

export async function clearVaultHolders(): Promise<void> {
  await clearIndexedShare()
  clearSessionShare()
}
