# Experimental hybrid identity profile

This profile is a prototype, not a registered DID method or a production-ready
security protocol. X-Wing is an Internet-Draft, the profile has not received an
independent security review, and its identifiers and encodings may change.
Do not use it to protect real identities or secrets.

## Runtime and usage

JavaScript defaults to native WebCrypto Ed25519, ML-DSA-65 and
`MLKEM768-X25519` seed import (Node 26.10 or later). An explicit
`{ backend: 'portable' }` option uses WebCrypto Ed25519 and a JavaScript
ML-DSA-65 implementation, with JavaScript Ed25519 public-key and X-Wing
key derivation; it also
requires a secure context with WebCrypto and secure randomness. Pass this
option to `fromSeed`, `verifyQuantumIdentity`, `verifyQuantumSignature`, and
`encryptQuantum` when using the portable backend. Backend selection is local
and does not change the DID or wire format; there is no automatic fallback.

HPKE uses `@hpke/core` and `@hpke/hybridkem-x-wing`; the latter implements
ML-KEM in JavaScript. Portable ML-DSA uses `@noble/post-quantum`, which has
not been independently audited. JavaScript cryptography does not provide a
constant-time guarantee, and portable signing keeps ML-DSA secret key bytes in
JavaScript memory. Browser support depends on the runtime.
Swift requires a toolchain with the macOS/iOS 26 SDK and macOS 26 or iOS 26
at runtime. Unsupported runtimes must not fall back to classical encryption.

```ts
import { mnemonicToSeedSync } from '@scure/bip39'
import { QuantumIdentity, encryptQuantum } from '@local-hosting/did/experimental/quantum'
import { nameFromDid, colorFromDid } from '@local-hosting/did/display'

// Validate a securely generated mnemonic before deriving its seed.
const seed = mnemonicToSeedSync(mnemonic)
const recipient = await QuantumIdentity.fromSeed(seed)
const did = recipient.publicIdentity.did
const name = nameFromDid(did)
const color = colorFromDid(did)
// Obtain and independently authenticate the recipient's DID before pinning it.
const envelope = await encryptQuantum(recipient.publicIdentity, did, plaintextBytes)
const plaintext = await recipient.decrypt(envelope)
```

On a browser without native ML-DSA or X-Wing seed import, opt into the
portable backend explicitly:

```ts
const options = { backend: 'portable' } as const
const recipient = await QuantumIdentity.fromSeed(seed, options)
const envelope = await encryptQuantum(recipient.publicIdentity, recipient.publicIdentity.did, plaintextBytes, options)
```

In Swift, use `QuantumIdentity(seed:)`, `encryptQuantum(_:expectedDid:plaintext:)`
and `identity.decrypt(_:)`. The seed is a 64-byte BIP-39 seed; the library does
not validate its entropy or generate a mnemonic. The same mnemonic, BIP-39
passphrase and profile produce the same keys and DID. Public-key bindings and
ciphertexts are randomized and need not be byte-for-byte identical.

Display uses the existing display registry. Pin the same wordlists, options,
and registry on every device; names and colors are neither unique nor proof of
identity. The built-in fallback is only a small demonstration vocabulary.

## Encoding and security boundaries

All labels below are UTF-8 bytes. Derive three 32-byte seeds from the BIP-39
seed using HKDF-SHA-256, salt `did.experimental.quantum.v1`, and respective
info values `ed25519`, `ml-dsa-65`, and `xwing`. The X-Wing seed expands
according to the X-Wing draft.

The DID is `did:quant:z` followed by base58btc of SHA-256 over
`did.experimental.quantum.v1.identity\0 || ed25519-public || ml-dsa-65-public`.
The fixed public-key lengths are 32 and 1952 bytes. The unregistered `quant`
method does not currently have a DID resolver or JWT integration.

The public identity contains the DID, both signing public keys, the 1216-byte
X-Wing public key, and two binding signatures. The signatures cover
`did.experimental.quantum.v1.binding\0 || UTF8(did) || xwing-public`.
Operation signatures cover `did.experimental.quantum.v1.signature\0 || message`.
Both Ed25519 and ML-DSA-65 signatures are required. Binary fields use canonical,
unpadded base64url. Verification requires an externally supplied expected DID:
self-consistency alone does not identify a person.

The JavaScript and Swift `QuantumSigner` interfaces allow a signer to keep private keys
outside the calling code. Its algorithm identifier is
`ed25519+ml-dsa-65-v1`; its `sign` method uses the operation signature domain
above. The interface does not define message framing, lifecycle authorization,
or how an external signer protects its keys.

Encryption is anonymous HPKE base mode with X-Wing, HKDF-SHA-256 and
AES-256-GCM. HPKE `info` is `did.experimental.quantum.v1.hpke`; its associated
data is the recipient DID. The envelope contains the suite identifier
`xwing-hkdf-sha256-aes256gcm-v1`, recipient DID, encapsulation and ciphertext.
Unknown suites and mismatched recipients are rejected; there is no classical
fallback. Verify the recipient identity and its binding against a pinned DID
before encryption. Authenticate the sender separately with a signature.
Applications that need sender authentication must define a canonical signed
representation binding the envelope, sender, recipient and message context;
signing plaintext alone is not a complete messaging protocol.

This profile does not implement key rotation, revocation, rollback or conflict
detection, PQ-only transition, forward secrecy, sync, or TOFU storage. The
phrase restores initial keys, not a current history. Static recipient-key
compromise can expose previously recorded ciphertexts. Metadata, message
replay, device compromise, weak randomness, phishing and denial of service are
not solved by this profile.

## Proposed key lifecycle API

The following is a design proposal, **not an implemented API or wire
specification**. It requires a new profile version: the current DID commits to
the initial signing keys, not a recovery policy. Do not treat the proposal as
an upgrade to existing identities or rely on it for production.

The library would create and verify signed lifecycle records. The consumer
would persist trusted state and history, distribute records, manage private
keys, and present conflicts to users. No server is required for verification.

```ts
// Illustrative names and shapes, not current exports.
const genesis = await createIdentity(seed, { recoveryPolicy })
const draft = createUpdate(trustedState, {
  changes: [
    { type: 'add', key: newEncryptionPublicKey },
    { type: 'revoke', keyId: oldEncryptionKeyId }
  ]
})
const record = await authorizeUpdate(draft, rootSigner)
const result = applyUpdate(trustedState, knownRecords, record)
```

`createUpdate` prepares one atomic transition; `authorizeUpdate` signs it; and
`applyUpdate` verifies and returns a new state without changing the caller's
state. The record would bind the DID, profile version, parent record hash,
sequence, changes, key purposes and algorithm identifiers. Exact canonical
encoding, identifiers, size limits and signature domains must be specified
before implementation.

Initially, normal updates require **both** authorized Ed25519 and ML-DSA-65
signatures. Verification uses the policy in the trusted parent state, never a
policy selected by the incoming record. A hybrid-authorized policy update
could permit PQ-only authorization later. Clients that cannot verify the new
policy must reject it rather than fall back to classical-only verification.

### Results and offline state

The proposed result is a discriminated union; no failure silently changes the
trusted state:

| Result | Meaning |
| --- | --- |
| `applied` | Valid child of the accepted head; returns the new state. |
| `alreadyApplied` | This exact record is already known; no state change. |
| `missingParent` | Its parent is unknown; obtain and verify the missing history. |
| `fork` | Its parent is known but is not the accepted head; retain both branches for explicit resolution. |
| `invalid` | Encoding, signatures, authorization or transition rules fail; include a reason. |

`knownRecords` must retain enough verified ancestry and record identifiers to
distinguish a replay, a missing parent and a fork. Bootstrap verifies the chain
from an independently trusted genesis; later updates extend a durably pinned
head. An unknown-parent record remains untrusted until its ancestry is
verified; report a fork only after validating the record against its known
parent's policy. A signature or a sequence number alone cannot prove that a
head is current. An offline device cannot see a revocation or conflicting
branch until it receives it; a relay can withhold newer records. Fork
resolution, rollback protection after restoring a backup, and rules for
accepting historical operations need their own specified policy and cannot be
inferred from local wall-clock timestamps.

### Recovery and revocation

A new genesis should commit an independently held recovery policy, including
authorized recovery keys and any threshold. Recovery must be authenticated
under that policy and have explicit rules for replacing or revoking compromised
keys. Deriving the recovery authority from the same stolen phrase does not
protect against phrase compromise. Recovery authorization cannot prevent an
attacker from using already compromised keys before other devices receive the
recovery update, nor does it by itself resolve concurrent histories.

Revoking an operational key prevents its future use under the updated state;
it does not erase previously accepted data or prove when an offline operation
was created. Rotating an encryption key protects future encryption. Existing
data must be decrypted and re-encrypted or its content key rewrapped as
appropriate; neither action restores secrecy after plaintext or old keys were
exposed. Back up or synchronize the verified history: the phrase alone only
reproduces initial keys.

### Usability, simplicity and symmetry critique

- **Usability:** The prepare/sign/apply flow exposes security boundaries, but
  users should not need to understand record hashes. Consumer UI should show
  trusted, unverified, stale, revoked and conflict states; warn before sending
  to stale keys; and offer an explicit way to compare fingerprints and resolve
  forks. Offline users cannot be promised up-to-date revocation status.
- **Recovery trade-off:** An independent authority improves compromise
  recovery but adds backup and coordination burden. A threshold can tolerate
  lost recovery keys, but too high a threshold can permanently lock out the
  user. The product must make those trade-offs visible during setup.
- **Simplicity:** One signed update with a list of changes is easier to audit
  than separate rotation and revocation protocols. Avoid automatic fork
  winners, implicit key replacement and hidden classical fallbacks. Rewrapping
  is a separate data operation, not a side effect of updating identity state.
- **Symmetry:** Use the same prepare/authorize/apply model and equivalent
  result cases for adding, rotating and revoking signing or encryption keys in
  JS and Swift. Their key purposes remain distinct: signing keys authorize,
  encryption keys decrypt, and recovery keys follow the recovery policy. A
  revoked key is not interchangeable with an unavailable key.
- **Remaining design work:** Define canonical encoding, genesis and recovery
  commitments, authorization and transition rules, fork resolution, history
  and resource limits, and cross-SDK vectors. Independently review the profile
  before implementation or deployment.

## Verification

`yarn test:quantum:interop` builds the JS package and checks both directions
against the Swift implementation using public test material. The shared
`vectors/quantum-experimental.vectors.json` fixture checks deterministic
recovery and display. These tests are not a substitute for independent review.
