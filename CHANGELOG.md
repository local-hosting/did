# Changelog

## 0.1.3 (unreleased)

- `did:jwk`: `encodeDidJwkFromPublicKey`, `publicKeyToJwk`, `isDidJwkString`; JWK encode/parse + signing-principal tests.

## 0.1.2

- Remove `./signing` export (grant approval binding is product-owned).

## 0.1.1

- Noble / Scure stacks are peer dependencies (2.4.x) so hosts do not bundle a second copy.

## 0.1.0

- Initial `@local-hosting/did`: crypto, parse, resolve, did:key / did:jwk / entity-signing (registry-driven), JWT ES256K, principal helpers.
- Vendor-neutral core; consumers configure method registry and wire domains.