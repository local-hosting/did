SPM package — `@local-hosting/did` Swift mirror (crypto + entity-signing; parity against repo `vectors/`).

```bash
swift test --package-path packages/swift
```

Conformance: `CryptoParityFixtureTests`, `SymmetricAeadTests`, JWT/signing tests under `Tests/DIDTests/`.

Fixture: `Tests/DIDTests/Resources/crypto-parity.vectors.json` (kept in sync via `yarn generate:vectors` from repo root).