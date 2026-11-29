# Security

Report vulnerabilities privately to the repository maintainers (GitHub Security Advisories or maintainer contact).

Trust decisions: **resolve → verification method → cryptographic verify**. Parsing or `entityKindFromDidLoose` alone is not authentication. Method registry and HKDF policy: [docs/spec/entity-signing-method.md](docs/spec/entity-signing-method.md).

## JWT / auth helpers

- Prefer **`JWTUtils.verifyJWT(jwt, verifier, { audience, subject })`** for auth — bind `aud` (and `sub` when known).
- Do **not** authorize with `parseJWT` or `isJWTExpired` alone. Missing/`exp`-unreadable tokens are treated as expired (fail closed) by the expiry helpers; that is still not a signature check.
- After **`configureEntitySigningRegistry`**, default **`createResolver()`** / **`publicKeyForVerificationMethod`** follow the active registry. Explicit apps may still pass `createEntitySigningMethod(appRegistry)` into `createResolver([...])`.