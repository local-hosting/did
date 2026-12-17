# Security

Report vulnerabilities privately to the repository maintainers (GitHub Security Advisories or maintainer contact).

Trust decisions: **resolve → verification method → cryptographic verify**. Parsing or `entityKindFromDidLoose` alone is not authentication. Method registry and HKDF policy: [docs/spec/entity-signing-method.md](docs/spec/entity-signing-method.md).

The [experimental hybrid profile](docs/spec/quantum-experimental.md) is not
security-reviewed or production-ready. Existing secp256k1 encryption and
signatures are not post-quantum secure.

## JWT / auth helpers

- Prefer **`verifyDidJWT(jwt, { audience, subject? })`** for auth — resolve issuer DID → verification method → verify (audience required).
- Or **`JWTUtils.verifyJWT(jwt, verifier, { audience, subject })`** when you already hold a verifier — bind `aud` (and `sub` when known).
- Do **not** authorize with `parseJWT` or `isJWTExpired` alone. Missing/`exp`-unreadable tokens are treated as expired (fail closed) by the expiry helpers; that is still not a signature check.
- After **`configureEntitySigningRegistry`**, default **`createResolver()`** / **`publicKeyForVerificationMethod`** follow the active registry. Explicit apps may still pass `createEntitySigningMethod(appRegistry)` into `createResolver([...])`.
- ECDH seals bind the compressed ephemeral public key into HKDF info and AES-GCM AAD. Deterministic wire builders live under `@local-hosting/did/testing` (not production `/crypto`).