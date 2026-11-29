# Architecture

```text
parse/          URI split (method-agnostic)
methods/        did:key, did:jwk, entity-signing (registry-driven)
resolve/        createResolver + verify-via-vm
crypto/         keys, JWK parity, multicodec, ECDH
jwt/            ES256K utilities
principal/      SigningPrincipal factories
signing/        domain-separated message layouts (e.g. grant binding)
```

Extension: implement `DidMethod`, register with `createResolver([…])`. Entity kinds are **strings** registered by the app via `createEntitySigningRegistry`.

**DID Core vocabulary:** public types use `DidDocument`, `VerificationMethod`, `DidResolutionResult`. **Parse ≠ verify** — use `resolve` → verification method → crypto verify (`verify-via-vm`) for authentication; `entityKindFromDidLoose` is display-only.