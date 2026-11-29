# Did (Swift)

SPM package for cross-platform DID/crypto parity with `packages/js`.

- Golden vectors: repo root `vectors/crypto-parity.vectors.json` (bundled in `DidTests`).
- **v0.1:** fixture load + schema smoke tests; byte-level crypto port tracks JS `Did` module.
- Consumers (e.g. downstream apps) should depend on this package once crypto APIs land; until then run parity in JS.