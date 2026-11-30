# CLI — identity (`1-identity.swift`)

Consumer demo aligned with [`examples/js/identity/run.ts`](../../js/identity/run.ts): BIP39 → DID → display → shared-key → JWT.

```bash
swift run --package-path examples/swift/cli identity
```

Shared logic: [`lib/ConsumerDemo.swift`](lib/ConsumerDemo.swift) (also used by [`../mac/`](../mac/)).