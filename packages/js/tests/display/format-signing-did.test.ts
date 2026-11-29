import { describe, expect, it } from 'vitest'
import { formatSigningDidDisplay, formatSigningDidFromWire } from '../../src/display/signing-did-format.js'

const LEGACY =
  'did:locker:z7r8ooyWaFgbXoWWxq4PsnhqzZvfXY6e5zbvFVT8TfKRsMEwHvpvDqEFuxpGHSCgPKVtfZUcLNNkw9RWEhk8hjvkArcJR'
const LOCKER =
  'did:locker:z7r8osfZPcaG7rSh2JZqQ7jqVM8LqJYg3KS1wCsr9MjjuMgfswmdZ9XwR6kgNPjsDVWQ9giKUkkiwhV3on9ET7bQJ3gmU'

describe('formatSigningDidDisplay', () => {
  it('full returns canonical URI', () => {
    expect(formatSigningDidDisplay(LOCKER, 'full')).toBe(LOCKER)
  })

  it('truncated abbreviates typed signing DIDs', () => {
    expect(formatSigningDidDisplay(LEGACY, 'truncated')).toBe('rcJR')
    expect(formatSigningDidDisplay(LOCKER, 'truncated')).toMatch(/^[1-9A-HJ-NP-Za-km-z]{4}$/)
    expect(formatSigningDidDisplay(LOCKER, 'truncated').length).toBeLessThan(LOCKER.length)
  })

  it('multibase returns z-payload without did method prefix', () => {
    expect(formatSigningDidDisplay(LEGACY, 'multibase')).toBe(LEGACY.slice('did:locker:'.length))
    expect(formatSigningDidDisplay(LOCKER, 'multibase')).toBe(LOCKER.slice('did:locker:'.length))
  })

  it('returns em dash for empty wire input via formatSigningDidFromWire', () => {
    expect(formatSigningDidFromWire('', 'truncated')).toBe('—')
  })

  it('rejects invalid wire input', () => {
    expect(() => formatSigningDidFromWire('not-a-did', 'truncated')).toThrow(/Invalid signing DID/)
  })
})