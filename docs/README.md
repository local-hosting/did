# Standards index — `@local-hosting/did`

Vendor-neutral decentralized identity for **secp256k1**: DID methods, resolution, JWT (ES256K), and pluggable display. Downstream apps own method names, HKDF `info`, ECDH salt, and nickname wordlists.

## Post-quantum interoperability experiment

The [experimental hybrid profile](spec/quantum-experimental.md) tests
deterministic identities, dual signatures and X-Wing HPKE across Node and Swift.
It is **not production-ready**. Existing secp256k1 APIs are not post-quantum
secure.

## Specifications

| Topic | Document |
| --- | --- |
| Entity-signing methods (`did:<app-method>:z…`) | [spec/entity-signing-method.md](spec/entity-signing-method.md) |
| Experimental hybrid profile | [spec/quantum-experimental.md](spec/quantum-experimental.md) |
| Parse vs verify (auth) | [SECURITY.md](../SECURITY.md) |
| Shared golden bytes (`identity-crypto-parity-v1`) | [../vectors/README.md](../vectors/README.md) |

## Consumer guides

| Runtime | Guide |
| --- | --- |
| TypeScript / Node | [js-consumer-adoption.md](js-consumer-adoption.md) |
| Swift (SPM) | [swift-consumer-adoption.md](swift-consumer-adoption.md) |
| Runnable demos | [examples.md](examples.md) |

## Package map (`packages/js` exports)

| Export | Role |
| --- | --- |
| `@local-hosting/did` | Types, errors |
| `/crypto` | Keys, ECDH wire, shared-key AES-GCM, HKDF seed → signing key, multicodec |
| `/parse` | DID URI parse |
| `/resolve` | DID Core–shaped resolution; `extractPublicKeyForAuth` |
| `/methods/key` | `did:key` |
| `/methods/jwk` | `did:jwk` |
| `/methods/entity-signing` | Registry-driven app methods |
| `/jwt` | ES256K mint/verify helpers |
| `/principal` | Signing principal helpers |
| `/display` | Alias/color registry (app supplies wordlists) |

## Swift source layout (`packages/swift`)

SPM uses **`Sources/DID/`** (the Swift equivalent of JS `src/`). Subfolders mirror JS export domains — one **`DID`** module (`import DID`), no sub-targets:

| Folder under `Sources/DID/` | JS export |
| --- | --- |
| `display/` | `@local-hosting/did/display` |
| `crypto/` | `/crypto` |
| `jwt/` | `/jwt` |
| `resolve/` | `/resolve` |
| `methods/entity-signing/` | `/methods/entity-signing` |
| `methods/key/` | `/methods/key` |
| `methods/jwk/` | `/methods/jwk` |

Tests: `Tests/DIDTests/` (SPM convention, parallel to `packages/js/tests/`).

## Conformance

**Release gate for this repo:** `yarn check` at the root (build, typecheck, vendor-neutral scan, Vitest under `packages/js/tests`, examples smoke).

| Suite | Location | What it proves |
| --- | --- | --- |
| Neutral wire goldens | `packages/js/tests/parity/crypto-parity-vectors.test.ts` | Sign, verify, DID parse, ECDH wire on `vectors/crypto-parity.vectors.json` |
| JWT / JWK / security | `packages/js/tests/{jwt,crypto,methods,security,compliance,display}/` | Method drivers and ES256K behavior |
| Swift byte parity | `packages/swift` → `CryptoParityFixtureTests` | Same neutral vectors as JS |
| Swift JWT / display | `packages/swift` → `JWTUtilsTests`, `DisplayTests` | ES256K round-trip; alias seed parity with JS |

**App wire profile regression** (custom `wireDomains`, facades, events) belongs in the **consumer** repo, not here. Use the same `identity-crypto-parity-v1` schema with your own `wireDomains` and regenerate locally — do not byte-copy this repo’s `vectors/` file.

## Maintainer

| Topic | Document |
| --- | --- |
| Socket / supply chain | [socket-ci.md](socket-ci.md) |
| npm + GitHub Packages publish | [npm-publish.md](npm-publish.md) |

## Agent / contributor boundary

See [../AGENTS.md](../AGENTS.md).