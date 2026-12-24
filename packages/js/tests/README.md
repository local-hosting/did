# Conformance tests — `@local-hosting/did`

These tests are the **release gate** for vendor-neutral DID behavior. Downstream apps should not duplicate generic wire coverage.

| Directory | Covers |
| --- | --- |
| `parity/` | `identity-crypto-parity-v1` on repo `vectors/` |
| `jwt/` | ES256K mint/verify, expiry, security regressions |
| `crypto/` | Keys, recipient crypto, shared-key AES-GCM (`symmetric-aead`), HKDF-SHA256, PBKDF2-SHA256, SHA-256, English BIP39, Shamir split/combine, encrypt wire edge cases |
| `methods/` | `did:key`, `did:jwk`, entity-signing |
| `security/` | Parse/auth boundaries, JWK parity, resolver |
| `compliance/` | Resolution shape, entity ↔ did:key bridge |
| `display/` | Alias registry and signing-DID format helpers |
| `principal/` | Signing principal helpers, BIP39 → consistent DID |
| `build/` | Vite Rollup smokes on published `dist/` (no `node:buffer` / npm `buffer` in bundle) |
| `demo/` | Example runners smoke (`yarn test:examples` from repo root) |
| `perf/` | Optional encrypt throughput (`DID_PERF=1`) — not part of default `yarn check` gate unless enabled |

Runnable demos: [`../../examples/`](../../examples/README.md).

Run: `yarn test` from repo root (or `packages/js`).

Profile-specific golden files (custom `wireDomains`, product facades) belong in **consumer** repositories, not here.