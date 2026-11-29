# Changelog

## 0.1.2 (unreleased)

- Remove `./signing` export (grant approval binding is product-owned).

## 0.1.1

- Noble / Scure stacks are peer dependencies (2.4.x) so hosts do not bundle a second copy.

## 0.1.0

- Initial `@local-hosting/did`: crypto, parse, resolve, did:key / did:jwk / entity-signing (registry-driven), JWT ES256K, principal helpers.
- Vendor-neutral core; consumers configure method registry and wire domains.