# Examples

Runnable code for **`packages/js`** (`@local-hosting/did`) and **`packages/swift`** (`DID`). Two tiers: CLI identity smoke and a small browser or desktop UI demo — consumers can mirror the same layout in app repos.

| Tier | Path | Command |
| --- | --- | --- |
| **JS identity** | [`js/identity/`](js/identity/) | `yarn example:js:identity` |
| **JS browser** | [`js/browser/`](js/browser/) | `yarn example:js:browser` |
| **Swift CLI** | [`swift/cli/`](swift/cli/) | `swift run --package-path examples/swift/cli identity` |
| **Swift macOS** | [`swift/mac/`](swift/mac/) | `swift run --package-path examples/swift/mac` |

| Phase | TypeScript | Swift |
| --- | --- | --- |
| **Identity + JWT** | `yarn example:js:identity` | `swift run --package-path examples/swift/cli identity` |
| **UI demo** | `yarn example:js:browser` | `swift run --package-path examples/swift/mac` |

Shared tsconfig (JS): [`tsconfig.runtime.json`](tsconfig.runtime.json).

Build JS before yarn examples (`yarn build` — wired into scripts). CI: `yarn test:examples` (JS); macOS job builds Swift examples.