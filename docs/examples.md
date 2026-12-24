# Runnable examples

| Tier | Path | Command |
| --- | --- | --- |
| **JS identity** | [`examples/js/identity/`](../examples/js/identity/) | `yarn example:js:identity` |
| **JS Shamir vault** | [`examples/js/vault/`](../examples/js/vault/) | `yarn example:js:vault` (2-of-3 split · any two shares restore the DID · one share fails) |
| **JS browser** | [`examples/js/browser/`](../examples/js/browser/) | `yarn example:js:browser` (dev server · port **5179** · identity, display, shared-key, JWT, Shamir vault) |
| **Swift CLI** | [`examples/swift/cli/`](../examples/swift/cli/) | `swift run --package-path examples/swift/cli identity` |
| **Swift macOS** | [`examples/swift/mac/`](../examples/swift/mac/) | `swift run --package-path examples/swift/mac` |

Index: [`examples/README.md`](../examples/README.md). CI: `yarn test:examples` (JS); Swift example compile on macOS.