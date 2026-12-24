# TypeScript consumer adoption

Install `@local-hosting/did` from **npmjs** (public). Node **≥ 26.15.1**. GitHub Packages mirror: org token + `publish-packages` workflow — see [npm-publish.md](./npm-publish.md).

## 1. Entity-signing registry (required for app methods)

Register **your** method names and HKDF info before minting or resolving `did:<method>:z…` URIs.

```ts
import {
  configureEntitySigningRegistry,
  configureEcdhWireDomains,
  createEntitySigningRegistry,
  createResolver
} from '@local-hosting/did'

const registry = createEntitySigningRegistry({
  methods: ['user', 'agent', 'host', 'worker', 'org', 'resource'],
  methodAliases: { server: 'host', bot: 'agent' },
  bareBase58StorageMethods: ['resource'],
  hkdfSaltV1: 'myapp.identity.bip39-to-secp256k1-signing.hkdf-salt.v1',
  hkdfInfoV1: {
    user: 'myapp.identity.signing.v1.user',
    agent: 'myapp.identity.signing.v1.agent',
    resource: 'myapp.identity.signing.v1.resource'
    // one entry per methods[] entry you derive keys for
  }
})

configureEntitySigningRegistry(registry)
configureEcdhWireDomains({ saltUtf8: 'myapp-ecdh-aesgcm-v1' })

export const resolver = createResolver()
```

Details: [spec/entity-signing-method.md](spec/entity-signing-method.md).

## 2. Keys and DIDs

```ts
import { PrivateKey, addMulticodecPrefix } from '@local-hosting/did/crypto'
import {
  formatEntityDidUri,
  multibaseKeyIdFromPublicKey
} from '@local-hosting/did/methods/entity-signing'

const privateKey = PrivateKey.fromRandom()
const publicKey = await privateKey.toPublicKey()
const multibase = multibaseKeyIdFromPublicKey(publicKey, addMulticodecPrefix)
const did = formatEntityDidUri('user', multibase)
```

`did:key` and `did:jwk` live under `/methods/key` and `/methods/jwk`. Prefer entity-signing when you need app method names on the wire.

## 3. Shared-key encryption (32-byte DEK-style keys)

For data encrypted under a **pre-shared** 32-byte key (locker DEK, wrapped key material), use `/crypto` — not ECDH recipient encryption:

```ts
import { decryptWithSharedKey, encryptWithSharedKey } from '@local-hosting/did/crypto'

const key = new Uint8Array(32) // from your KDF / wrap layer
const boxed = await encryptWithSharedKey(key, plaintext, optionalAadBytes)
const plain = await decryptWithSharedKey(key, boxed, optionalAadBytes)
```

Wire shape: `SharedKeyCiphertext` (`iv`, `ct`, `tag` as base64). For on-disk framing, use the binary pair so callers do not round-trip base64:

```ts
import { decryptSharedKeyBytes, encryptSharedKeyBytes, hkdfSha256 } from '@local-hosting/did/crypto'

const rawKey = hkdfSha256(ikm, saltBytes, infoBytes, 32) // salt/info stay app-owned
const boxed = await encryptSharedKeyBytes(rawKey, plaintextBytes, optionalAadBytes)
const plain = await decryptSharedKeyBytes(rawKey, boxed, optionalAadBytes)
```

`SharedKeyCiphertextBytes.ciphertext` is WebCrypto combined bytes (`ciphertext || tag`). Use `isSharedKeyCiphertext` to validate the JSON wire shape. Tests: `packages/js/tests/crypto/symmetric-aead.test.ts`, `packages/js/tests/crypto/hkdf.test.ts`.

English BIP39, PBKDF2-SHA256, and SHA-256 also live on `/crypto`. Apps still own typed mnemonic prefixes, KDF salts, and iteration counts:

```ts
import {
  generateEnglishMnemonic,
  mnemonicToSeed,
  pbkdf2Sha256,
  sha256Hex,
  validateEnglishMnemonic
} from '@local-hosting/did/crypto'

const phrase = generateEnglishMnemonic(256)
const seed = mnemonicToSeed(phrase)
const wrapKey = await pbkdf2Sha256(passwordBytes, saltBytes, iterations, 32)
const digest = sha256Hex(payloadBytes)
```

## 3b. Shamir split and combine

Split opaque secret bytes. Apps choose who holds each share. Any `threshold` shares reconstruct the secret.

```ts
import { combineShares, splitSecret } from '@local-hosting/did/crypto'

const shares = splitSecret(secretBytes, 2, 3)
const restored = combineShares([shares[0], shares[2]])
```

Runnable demo: `yarn example:js:vault` and the vault card in `yarn example:js:browser` (IndexedDB · sessionStorage · recovery copy). Tests: `packages/js/tests/crypto/shamir.test.ts`.

## 4. Resolution and auth paths

```ts
import { extractPublicKeyForAuth } from '@local-hosting/did/resolve'

const publicKey = extractPublicKeyForAuth(did)
// use publicKey for signature verify — parsing alone is not authentication
```

See [SECURITY.md](../SECURITY.md).

## 5. JWT (ES256K)

```ts
import { JWTUtils } from '@local-hosting/did/jwt'

// Supply JWTSigner / JWTVerifier from your keys; bind aud/sub on verify in app code.
```

Tests: `packages/js/tests/jwt/`.

## 6. Display (optional nicknames / colors)

```ts
import {
  configureDisplayRegistry,
  createDisplayRegistry,
  aliasFromDid
} from '@local-hosting/did/display'

configureDisplayRegistry(
  createDisplayRegistry({
    defaultKind: 'user',
    fallback: { wordlists: [adjectives, colors, animals], seedIncludesKind: false },
    profilesByKind: {
      resource: { wordlists: natureLists, seedIncludesKind: true, dedupSlots: true }
    },
    colorFromSeed: myColorFn
  })
)

const alias = aliasFromDid(did)
```

Wordlist **data** stays in your app; only the hash/registry machinery ships here.

## 7. Test harness (`@local-hosting/did/testing`)

Vitest / integration harnesses can share stable pool helpers without pulling product identity code:

```ts
import { pregeneratePool, sha256Entropy, vitestWorkerNamespace } from '@local-hosting/did/testing'
import { prewarmSigningPrincipalPool } from '@local-hosting/did/testing'
```

- `sha256Entropy(label)` — deterministic 256-bit digests for labeled test slots (not production).
- `pregeneratePool(n, factory)` — parallel prewarm.
- `vitestWorkerNamespace()` — `main` vs `worker-<id>` for per-worker pools.
- `prewarmSigningPrincipalPool` / `SigningPrincipalPool` — stack pool over registered entity kinds.

## 8. Parity testing in your repo

- **Conformance:** depend on a released `@local-hosting/did` and run its test suite in CI, or import neutral vectors from this repo’s `vectors/` only for cross-checks.
- **Profile regression:** generate a **second** `identity-crypto-parity-v1` JSON with your production `wireDomains`; exercise your thin facades. Do not copy bytes from this repo’s neutral file.

Regenerate neutral vectors here: `yarn generate:vectors` (see [vectors/README.md](../vectors/README.md)).

## 9. What not to fork

Implement new crypto, new method drivers, or new JWT behavior **in this package** and release a semver bump. Consumer repos should hold configuration, UX (mnemonic flows, keychain), and product events only.