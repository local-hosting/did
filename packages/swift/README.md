SPM package — `@local-hosting/did` Swift mirror (crypto + entity-signing; parity against repo `vectors/`).

From **repo root**:

```bash
yarn test:swift
# or
swift test --disable-swift-testing --package-path packages/swift
```

From **`packages/swift`** (this directory):

```bash
swift test --disable-swift-testing
```

Do not pass `--package-path packages/swift` when you are already here — that resolves to `packages/swift/packages/swift` and fails with `chdir` errors.

Examples from **`packages/swift`** (not repo root):

```bash
swift run --package-path ../../examples/swift/cli identity
# or from anywhere in the repo:
yarn example:swift:identity
```

Conformance: `CryptoParityFixtureTests`, `SymmetricAeadTests`, JWT/signing tests under `Tests/DIDTests/`.

Fixture: `Tests/DIDTests/Resources/crypto-parity.vectors.json` (kept in sync via `yarn generate:vectors` from repo root).