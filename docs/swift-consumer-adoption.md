# Swift consumer adoption

`packages/swift` implements the same `identity-crypto-parity-v1` contract as `packages/js` (see `swift test --package-path packages/swift`).

## SPM dependency

```swift
// Package.swift (consumer app) — root manifest resolves from the git tag
.package(url: "https://github.com/local-hosting/did.git", exact: "0.2.7")

// target dependencies:
.product(name: "DID", package: "did")
```

Sibling checkout: `.package(path: "../../local-hosting/did/packages/swift")` with `.product(name: "DID", package: "swift")`.

## App wire profile

Production apps must **not** rely on generic `vectors/` `wireDomains`. Configure the active registry before crypto (mirror your TypeScript `entity-signing-registry`):

```swift
import DID

public let myAppEcdhAesGcmHkdfSalt = "myapp-ecdh-aesgcm-v1"

public func ensureAppEntitySigningRegistry() {
  configureEntitySigningRegistry(
    createEntitySigningRegistry(
      CreateEntitySigningRegistryOptions(
        methods: ["user", "agent", "resource", "host", "worker", "org"],
        methodAliases: ["server": "host", "bot": "agent"],
        bareBase58StorageMethods: ["resource"],
        hkdfInfoV1: [
          "user": "myapp.identity.signing.v1.user",
          "agent": "myapp.identity.signing.v1.agent",
          "resource": "myapp.identity.signing.v1.resource",
          "host": "myapp.identity.signing.v1.server",
          "worker": "myapp.identity.signing.v1.worker",
          "org": "myapp.identity.signing.v1.org"
        ]
      )
    )
  )
  configureEcdhWireDomains(saltUtf8: myAppEcdhAesGcmHkdfSalt)
}
```

**Profile regression:** keep a parallel `identity-crypto-parity-v1` fixture in your app repo with production `wireDomains`. **Neutral conformance** stays in this repo’s `vectors/` — do not byte-copy between files.

## Migrating from duplicated in-app crypto

1. Add the `Did` product dependency.
2. Call your `ensureAppEntitySigningRegistry()` at process startup (before identities).
3. Replace hand-rolled multibase/DID formatting with `Did` (`formatEntityDidUri`, `multibaseKeyIdFromPublicKey`, `extractPublicKeyForAuth`).
4. Route signing/ECDH through `DID.PrivateKey` / `DID.PublicKey` (`encrypt`, `decrypt`, `encryptForRecipient`) or thin wrappers; delete parallel crypto targets once call sites move.
5. JWT (ES256K) and display nicknames: `DID` (`jwt/`, `display/` sources — same behavior as JS exports).

## Source layout

Library sources live under `Sources/DID/`, with subfolders aligned to JS `src/` (`display/`, `crypto/`, `jwt/`, `parse/`, `resolve/`, `methods/…`, `testing/`). Testing helpers (`sha256Entropy`, `pregeneratePool`, `SigningPrincipalPool`) are `@_spi(Testing)`, matching the JS `/testing` subpath. SPM exposes a single **`DID`** library product (`import DID`).

## Conformance

| Capability | Swift `DID` | JS `@local-hosting/did` |
| --- | --- | --- |
| secp256k1 sign/verify, ECDH wire | yes (`CryptoParityFixtureTests`) | yes |
| entity-signing registry | yes | yes |
| JWT ES256K | yes (`JWTUtilsTests`; claims as `JSONValue`, result fields match JS) | yes — `packages/js/tests/jwt/` |
| JWT verify cache, `parseExpiresInStrict` | yes (`JWTVerifyCacheTests`) | yes — `packages/js/tests/jwt/` |
| Display registry | yes (`DisplayTests`, `FormatSigningDidTests`) | yes — `packages/js/tests/display/` |
| `parseDidUri`, signing DID validation | yes (`EntitySigningDidTests`) | yes — `packages/js/tests/methods/entity-signing/` |
| Resolver (`createResolver`, key / jwk / entity methods) | yes (`ResolverTests`) | yes — `packages/js/tests/compliance/`, `methods/jwk/`, `security/` |
| Recipient crypto (`encryptAnonymousForRecipient`, `decryptFromSenderToBytes`) | yes (`RecipientCryptoTests`) | yes — `packages/js/tests/crypto/` |

Swift-only: `withEntitySigningRegistry(_:operation:)` scopes a registry to the current task and its children (structured concurrency) without changing the process-wide registry.
