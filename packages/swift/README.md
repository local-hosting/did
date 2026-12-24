SPM package — `@local-hosting/did` Swift mirror (crypto + entity-signing; parity against repo `vectors/`).

From **repo root**:

```bash
yarn test:swift
# or
swift test --disable-xctest
# nested path consumers:
swift test --disable-xctest --package-path packages/swift
```

From **`packages/swift`** (this directory):

```bash
swift test --disable-xctest
```

(`swift test` alone still starts an empty XCTest harness first — there are no `XCTestCase` tests anymore.)

Do not pass `--package-path packages/swift` when you are already here — that resolves to `packages/swift/packages/swift` and fails with `chdir` errors.

Examples from **`packages/swift`** (not repo root):

```bash
swift run --package-path ../../examples/swift/cli identity
# or from anywhere in the repo:
yarn example:swift:identity
```

JWT verify/parse returns `JWTVerificationResult` with Sendable `JSONValue` claims — same fields as JS (`issuer`, `header`, `signature`, `payload`). Use `payload?.toJSONObject()` at app boundaries if you need `[String: Any]`.

Conformance: Swift Testing `@Suite` names align with Vitest `describe` strings under `packages/js/tests/`. Fixture: `Tests/DIDTests/Resources/crypto-parity.vectors.json` (kept in sync via `yarn generate:vectors` from repo root).