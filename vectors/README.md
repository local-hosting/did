Shared crypto/DID parity fixtures for `packages/js` and `packages/swift` tests.

| File | Schema | Notes |
| --- | --- | --- |
| `crypto-parity.vectors.json` | `identity-crypto-parity-v1` | Cross-SDK golden bytes; `wireDomains` holds fixture HKDF/ECDH/method registry strings used to reproduce those bytes. |

Parity tests call `configureCryptoParityWireProfile()` (reads `wireDomains` from this JSON). Package **defaults** remain vendor-neutral (`identity.*` salts/info).

Regenerate: maintain a generator in the repo that owns your wire profile, then copy/update this JSON. The `vectors/` tree is excluded from product-name scans because fixtures may embed historical wire literals.