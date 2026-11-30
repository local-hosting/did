SPM package — `@local-hosting/did` Swift mirror (crypto + entity-signing; parity against repo `vectors/`).

```bash
swift test --package-path packages/swift
```

Conformance: `CryptoParityFixtureTests`, `SymmetricAeadTests`, JWT/signing tests under `Tests/DIDTests/`.

JWT verify/parse returns `JWTVerificationResult` with Sendable `JwtJSONValue` claims — same fields as JS (`issuer`, `header`, `signature`, `payload`). Use `payload?.toJSONObject()` at app boundaries if you need `[String: Any]`.

Fixture: `Tests/DIDTests/Resources/crypto-parity.vectors.json` (kept in sync via `yarn generate:vectors` from repo root).