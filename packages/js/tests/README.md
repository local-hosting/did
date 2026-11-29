# Conformance tests — `@local-hosting/did`

These tests are the **release gate** for vendor-neutral DID behavior. Downstream apps should not duplicate generic wire coverage.

| Directory | Covers |
| --- | --- |
| `parity/` | `identity-crypto-parity-v1` on repo `vectors/` |
| `jwt/` | ES256K mint/verify, expiry, security regressions |
| `crypto/` | Keys, recipient crypto, encrypt wire edge cases |
| `methods/` | `did:key`, `did:jwk`, entity-signing |
| `security/` | Parse/auth boundaries, JWK parity, resolver |
| `compliance/` | Resolution shape, entity ↔ did:key bridge |
| `display/` | Alias registry and signing-DID format helpers |
| `principal/` | Signing principal helpers |

Run: `yarn test` from repo root (or `packages/js`).

Profile-specific golden files (custom `wireDomains`, product facades) belong in **consumer** repositories, not here.