Shared crypto/DID parity fixtures for `packages/js` and `packages/swift` tests (both must stay green on this file).

| File | Schema | Notes |
| --- | --- | --- |
| `crypto-parity.vectors.json` | `identity-crypto-parity-v1` | Cross-SDK golden bytes; `wireDomains` mirrors package-default `identity.*` HKDF/ECDH strings and a generic `resource` app method. |

Parity tests call `configureCryptoParityWireProfile()` (reads `wireDomains` from this JSON).

Regenerate from repo root:

```bash
yarn generate:vectors
```

Writes this file and copies to `packages/swift/Tests/DidTests/Resources/crypto-parity.vectors.json`.

**Trustbase** keeps a parallel fixture at `accord-labs/trustbase-ts/packages/spec/vectors/crypto-parity.vectors.json` (same `identity-crypto-parity-v1` shape, `wireDomains` use `accord.identity.*` / `trustbase-ecdh-aesgcm-v1`). Regenerate there via `yarn tsx tooling/scripts/core/generate-crypto-parity-vectors.ts` — do not byte-copy between repos.