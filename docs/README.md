# Standards index — `@local-hosting/did`

Vendor-neutral decentralized identity for **secp256k1**: DID methods, resolution, JWT (ES256K), and pluggable display. Downstream apps own method names, HKDF `info`, ECDH salt, and nickname wordlists.

## Specifications

| Topic | Document |
| --- | --- |
| Entity-signing methods (`did:<app-method>:z…`) | [spec/entity-signing-method.md](spec/entity-signing-method.md) |
| Parse vs verify (auth) | [SECURITY.md](../SECURITY.md) |
| Shared golden bytes (`identity-crypto-parity-v1`) | [../vectors/README.md](../vectors/README.md) |

## Consumer guides

| Runtime | Guide |
| --- | --- |
| TypeScript / Node | [js-consumer-adoption.md](js-consumer-adoption.md) |
| Swift (SPM) | [swift-consumer-adoption.md](swift-consumer-adoption.md) |

## Package map (`packages/js` exports)

| Export | Role |
| --- | --- |
| `@local-hosting/did` | Types, errors |
| `/crypto` | Keys, ECDH wire, HKDF seed → signing key, multicodec |
| `/parse` | DID URI parse |
| `/resolve` | DID Core–shaped resolution; `extractPublicKeyForAuth` |
| `/methods/key` | `did:key` |
| `/methods/jwk` | `did:jwk` |
| `/methods/entity-signing` | Registry-driven app methods |
| `/jwt` | ES256K mint/verify helpers |
| `/principal` | Signing principal helpers |
| `/display` | Alias/color registry (app supplies wordlists) |

Swift `Did` product today: **crypto + entity-signing** parity with JS (`packages/swift`). JWT and display are **JS-first** until ported; see conformance below.

## Conformance

**Release gate for this repo:** `yarn check` at the root (build, typecheck, vendor-neutral scan, Vitest under `packages/js/tests`).

| Suite | Location | What it proves |
| --- | --- | --- |
| Neutral wire goldens | `packages/js/tests/parity/crypto-parity-vectors.test.ts` | Sign, verify, DID parse, ECDH wire on `vectors/crypto-parity.vectors.json` |
| JWT / JWK / security | `packages/js/tests/{jwt,crypto,methods,security,compliance,display}/` | Method drivers and ES256K behavior |
| Swift byte parity | `packages/swift` → `CryptoParityFixtureTests` | Same neutral vectors as JS |

**App wire profile regression** (custom `wireDomains`, facades, events) belongs in the **consumer** repo, not here. Use the same `identity-crypto-parity-v1` schema with your own `wireDomains` and regenerate locally — do not byte-copy this repo’s `vectors/` file.

## Agent / contributor boundary

See [../AGENTS.md](../AGENTS.md).