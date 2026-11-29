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

## Git hooks

No commit history exists until you `git init` this tree. Keep it vendor-neutral:

```bash
git init
git config core.hooksPath .githooks
```

The `commit-msg` hook runs `scripts/check-commit-message-vn.mjs` (blocks `closed-host`, `example org`, and other closed-host names in messages). Workspace sources are scanned by `yarn check` (`check-vendor-neutral`).

## Layout

- `packages/js` — npm package (`@local-hosting/did`)
- `packages/swift` — SPM mirror (parity vectors)
- `vectors/` — shared crypto/DID goldens

## Consumers

Downstream apps pin integration work on branch **`refactor/did`** — see [docs/PORTING.md](docs/PORTING.md).