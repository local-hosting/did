# Changelog

## 0.1.11

- Swift JWT: Sendable `JSONValue` claims; `JWTVerificationResult` matches JS (`issuer`, `header`, `signature`).

## 0.1.10

- Conformance: BIP39 mnemonic → consistent user DID (`packages/js/tests/principal/bip39-signing-principal.test.ts`).

## 0.1.9

- JS/Swift consumer examples: display, shared-key AES round-trip, BIP39 mnemonic load/generate, ES256K JWT.
- Swift: `decryptWithSharedKeyToBytes` alongside string `decryptWithSharedKey`.

## 0.1.8

- Shared-key AES-GCM (`encryptWithSharedKey` / `decryptWithSharedKey`) on published `/crypto`.

## 0.1.7

- Drop npm `buffer` dependency; portable byte helpers and `Uint8Array` throughout published `dist/`.
- `PrivateKey` / `PublicKey` `toBuffer()` returns `Uint8Array`; use `toHex()` for hex strings.

## 0.1.5

- Restore `buffer` dependency; route runtime `Buffer` through `src/platform/buffer.ts` so published ESM bundles in Vite/browser graphs.

## 0.1.4

- Drop `buffer` polyfill dependency; use Node `node:buffer` (engines ≥ 26) to shrink supply-chain surface for Socket/npm audits.

## 0.1.3

- npmjs publish via Trusted Publishing; Socket `socket.yml` and release docs.
- npm tarball includes repo `LICENSE` and `CHANGELOG.md` (synced at pack time).

## 0.1.2

- `@local-hosting/did/testing`: `sha256Entropy`, `pregeneratePool`, `vitestWorkerNamespace`, `prewarmSigningPrincipalPool` / `SigningPrincipalPool`.

## 0.1.1

- Export `entitySigningDidFromPublicKey` from `/principal` (JS) and add Swift `SigningPrincipal` mint helpers.
- Registry-checked principal mint shared by seed and public-key DID formatting.

## 0.1.0

- Initial `@local-hosting/did`: crypto, parse, resolve, did:key / did:jwk / entity-signing (registry-driven), JWT ES256K, principal helpers.
- Noble / Scure stacks are peer dependencies (2.4.x) so hosts do not bundle a second copy.
- Vendor-neutral core; consumers configure method registry and wire domains.