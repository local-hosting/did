# Swift examples (`DID`)

Runnable tutorials for **`packages/swift`** — parallel to [`../js/`](../js/README.md) (CLI identity + macOS UI).

| Tier | Path | JS parity | Run |
| --- | --- | --- | --- |
| **CLI identity** | [`cli/`](cli/) | `examples/js/identity/run.ts` | `swift run --package-path examples/swift/cli identity` |
| **macOS UI** | [`mac/`](mac/) | `examples/js/browser/` | `swift run --package-path examples/swift/mac` |

Cross-platform contract: same as JS **`runConsumerDemo`** — BIP39 `alpha` mnemonic → consistent `did:user` → display (alias/name/color) → shared-key AES round-trip → ES256K JWT verify.

```bash
# from repo root
swift run --package-path examples/swift/cli identity
swift run --package-path examples/swift/mac
```

CI (macOS): compiles both example packages after `swift test` on `packages/swift`.