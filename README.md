# @local-hosting/did

Vendor-neutral DID library: **secp256k1** crypto, **did:key** / **did:jwk** / **entity-signing** method drivers, DID Core–shaped resolution, ES256K JWT.

## Install (Phase 1)

GitHub Packages (`access: restricted`):

```bash
yarn add @local-hosting/did
```

## Quick start

```ts
import { createResolver, createEntitySigningRegistry, configureEntitySigningRegistry } from '@local-hosting/did'

const registry = createEntitySigningRegistry({
  methods: ['user', 'agent', 'host', 'worker', 'org', /* app methods */]
})
configureEntitySigningRegistry(registry)

const resolver = createResolver()
const result = await resolver.resolve('did:user:z…')
```

Product-specific DID method names and HKDF info strings belong in the **app registry**, not the generic default. See [docs/spec/entity-signing-method.md](docs/spec/entity-signing-method.md).

## Dev

Node **≥26**. One-time on each machine (uses `packageManager` in root `package.json`):

```bash
corepack enable
yarn install
yarn test    # or yarn check
```

If `yarn` complains about Yarn 1.x, corepack is not active in that shell—re-run `corepack enable` or open a new terminal.

## Git hooks

Point hooks at `.githooks` after clone (`git config core.hooksPath .githooks`). The `commit-msg` hook runs `scripts/check-commit-message-vn.mjs` and rejects closed-host product names in messages. Workspace sources are scanned by `yarn check` (`check-vendor-neutral`).

## Layout

- `packages/js` — npm package (`@local-hosting/did`)
- `packages/swift` — SPM mirror (parity vectors)
- `vectors/` — shared crypto/DID goldens
