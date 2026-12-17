Shared crypto/DID parity fixtures for `packages/js` and `packages/swift` tests (both must stay green on this file).

| File | Schema | Notes |
| --- | --- | --- |
| `crypto-parity.vectors.json` | `identity-crypto-parity-v1` | Cross-SDK golden bytes; `wireDomains` mirrors package-default `identity.*` HKDF/ECDH strings and a generic `resource` app method. |
| `quantum-experimental.vectors.json` | `quantum-experimental-v1` | Public mnemonic and expected experimental DID and display; copied to the Swift test bundle. |

Parity tests call `configureCryptoParityWireProfile()` (reads `wireDomains` from this JSON).

Regenerate from repo root:

```bash
yarn generate:vectors
```

Writes this file and copies to `packages/swift/Tests/DIDTests/Resources/crypto-parity.vectors.json`.

## Consumer app fixtures

Downstream apps may keep a **parallel** `identity-crypto-parity-v1` JSON with the **same schema** but **app-specific** `wireDomains` (HKDF info strings, ECDH salt, extra method names). Regenerate with your own generator that targets your production registry — **do not byte-copy** this neutral file. Run those tests against thin facades in the consumer repo only.

Conformance for the shared library is defined solely by this repo’s `vectors/` and `packages/js/tests/parity/`. See [docs/README.md](../docs/README.md#conformance).