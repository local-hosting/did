# Threat model (v0.1)

## In scope

- secp256k1 key handling, JWK compressed-point recovery (requires `y` when parity matters)
- ECDH+AES-GCM wire format (fresh ephemeral sender key per encrypt unless caller supplies sk)
- JWT ES256K verify (`aud` string-only profile documented)
- Unregistered entity DID methods via app registry

## Out of scope

- Session actors, gateway JWT revocation, storage-path DID parsers, ledger digests — consumer apps.

## Assumptions

Consumers call verify APIs after resolve; they do not trust `validateDID`-style length checks alone for authorization.