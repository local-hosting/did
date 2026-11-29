# Swift consumer adoption

`packages/swift` implements the same `identity-crypto-parity-v1` contract as `packages/js` (see `swift test --package-path packages/swift`).

## Local SPM path (sibling checkout)

```swift
// Package.swift (consumer app)
.package(path: "../../local-hosting/did/packages/swift")

// target dependencies:
.product(name: "Did", package: "Did")
```

## Trustbase wire profile

Trustbase must **not** use the generic `vectors/` `wireDomains` in production. Configure the active registry before crypto (mirror `entity-signing-registry.ts`):

```swift
import Did

public let trustbaseEcdhAesGcmHkdfSalt = "trustbase-ecdh-aesgcm-v1"

public func ensureTrustbaseEntitySigningRegistry() {
  configureEntitySigningRegistry(
    createEntitySigningRegistry(
      CreateEntitySigningRegistryOptions(
        methods: ["user", "agent", "locker", "host", "worker", "org", "view"],
        methodAliases: ["server": "host", "bot": "agent"],
        bareBase58StorageMethods: ["locker"],
        hkdfInfoV1: [
          "user": "accord.identity.signing.v1.user",
          "agent": "accord.identity.signing.v1.agent",
          "locker": "accord.identity.signing.v1.locker",
          "host": "accord.identity.signing.v1.server",
          "worker": "accord.identity.signing.v1.worker",
          "org": "accord.identity.signing.v1.org",
          "view": "accord.identity.signing.v1.view"
        ]
      )
    )
  )
  configureEcdhWireDomains(saltUtf8: trustbaseEcdhAesGcmHkdfSalt)
}
```

Parity against Trustbase goldens stays in `accord-labs/trustbase-swift` fixture JSON (`wireDomains` use `accord.*` strings), not the vendor-neutral `vectors/` in this repo.

## Migrating from duplicated TrustbaseCore crypto

1. Add the `Did` product dependency.
2. Call `ensureTrustbaseEntitySigningRegistry()` at process startup (before identities).
3. Replace `DIDUtils` multibase/DID formatting with `Did` (`formatEntityDidUri`, `multibaseKeyIdFromPublicKey`, `extractPublicKeyForAuth`).
4. Route signing/ECDH through `Did.PrivateKey` / `Did.PublicKey` or thin wrappers; delete parallel `CryptoKeys` once call sites move.
5. Un-skip cross-platform tests only after Trustbase registry + `Did` are wired (generic parity already runs in this repo).