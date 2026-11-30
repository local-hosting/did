# AGENTS — local-hosting/did

This repo is the **vendor-neutral home** for DID + secp256k1 standards used by downstream apps. Product identity runtimes live in consumer monorepos.

## Commands

| Command | Purpose |
| --- | --- |
| `yarn install` | Workspace install |
| `yarn check` | VN scan, audit, build, typecheck, exports, **full JS tests**, examples smoke (local; rebuilds before examples) |
| `yarn check:ci` | Same gates as CI on Ubuntu — no duplicate build before examples smoke |
| `yarn test` | Vitest (`packages/js`) |
| `yarn generate:vectors` | Regenerate `vectors/` + Swift test bundle copy |

Swift (repo root): `yarn test:swift` (`swift test --disable-xctest`; Swift Testing only — no empty XCTest footer). Examples: `swift run --package-path examples/swift/cli identity` aligns with `yarn example:js:identity`. Example compile: `yarn build:swift-examples`

## Where to implement

| Change | Repo |
| --- | --- |
| New DID method behavior, crypto fix, JWT/JWK, resolver | **here** (`packages/js`, mirror in `packages/swift` when applicable) |
| App method names, HKDF info, ECDH salt, wordlists | **consumer** app config only |
| Keychain, session actors, ledger, sync | **consumer** — never import product names here |

## Vendor-neutral policy

`yarn check:vn` scans the tree for closed-host product references in committed sources and docs. Use neutral wording (“downstream app”, `myapp.identity.*`). Do not name specific product monorepos in this repo.

## Tests

- **Conformance:** `packages/js/tests/**` + `packages/swift` `CryptoParityFixtureTests` on neutral `vectors/`.
- Do not add duplicate parity suites in consumer repos for generic wire — consumers add **profile** fixtures only.

Index: [docs/README.md](docs/README.md).