# Entity-signing DID methods (unregistered)

Format: `did:<method-name>:z<multibase(secp256k1-pub multicodec)>`.

When multicodec matches **did:key**, use `toDidKey(entityDid)` / `entityDidToDidKey` from `/methods/key` or `/methods/entity-signing` — unregistered method prefix only; key bytes are identical.

These are **unregistered** DID methods: interoperability requires the same method registry and key derivation policy on both sides.

## Generic library default

`@local-hosting/did` ships a **generic** registry:

- `user`, `agent`, `host`, `worker`, `org`
- Aliases: `server` → `host`, `bot` → `agent`

It does **not** ship product-specific resource kinds. Apps register their own method names (e.g. `resource`, `document`, `session`).

## App-specific methods

```ts
import {
  configureEntitySigningRegistry,
  createEntitySigningRegistry,
  createEntitySigningMethod,
  createResolver
} from '@local-hosting/did'

const appRegistry = createEntitySigningRegistry({
  methods: ['user', 'agent', 'host', 'worker', 'org', 'resource'],
  methodAliases: { server: 'host', bot: 'agent' },
  bareBase58StorageMethods: ['resource'],
  hkdfInfoV1: {
    user: 'myapp.identity.signing.v1.user',
    resource: 'myapp.identity.signing.v1.resource'
  }
})

configureEntitySigningRegistry(appRegistry)

// Option A — default resolver tracks the active registry (aliases included):
const resolver = createResolver()

// Option B — freeze an explicit driver (no global registry dependency at resolve time):
const frozen = createResolver([
  keyMethod,
  jwkMethod,
  createEntitySigningMethod(appRegistry)
])
```

HKDF info strings, ECDH wire domains (`configureEcdhWireDomains` from `@local-hosting/did/crypto`), and extra method names belong in the **host app**, not in this package.

## Parse vs trust

- `entityKindFromDidLoose` — labels/UI only; invalid multibase ok.
- `parseEntitySigningDid` + signature verify — authentication paths.