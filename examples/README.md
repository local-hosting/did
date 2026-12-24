# Examples

Runnable code for **`packages/js`** (`@local-hosting/did`) and **`packages/swift`** (`DID`). Consumer-facing proof: entity signing, display (alias/name/color), shared-key encrypt/decrypt, ES256K JWT, and a 2-of-3 Shamir vault — CLI plus browser or macOS UI.

| Tier | Path | Command |
| --- | --- | --- |
| **JS identity** | [`js/identity/`](js/identity/) | `yarn example:js:identity` |
| **JS Shamir vault** | [`js/vault/`](js/vault/) | `yarn example:js:vault` |
| **JS browser** | [`js/browser/`](js/browser/) | `yarn example:js:browser` |
| **Swift CLI** | [`swift/cli/`](swift/cli/) | `swift run --package-path examples/swift/cli identity` |
| **Swift macOS** | [`swift/mac/`](swift/mac/) | `swift run --package-path examples/swift/mac` |

| Phase | TypeScript | Swift |
| --- | --- | --- |
| **Identity + JWT** | `yarn example:js:identity` | `swift run --package-path examples/swift/cli identity` |
| **Shamir vault** | `yarn example:js:vault` | — |
| **UI demo** | `yarn example:js:browser` | `swift run --package-path examples/swift/mac` |

Shared tsconfig (JS): [`tsconfig.runtime.json`](tsconfig.runtime.json).

Build JS before yarn examples (`yarn build` — wired into scripts). CI: `yarn test:examples` (JS); macOS job builds Swift examples.