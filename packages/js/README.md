# @local-hosting/did

Vendor-neutral **secp256k1** DIDs: `did:key`, `did:jwk`, app **entity-signing** methods, resolution, ES256K JWT, optional display nicknames.

Node **≥ 26**.

## CLI

The `did` command is a vendor-neutral, offline developer tool. It does not
require private keys or recovery phrases and does not store or manage
identities. Provide only public data as input.

```bash
# Syntax only; parsing does not verify control or ownership.
did parse did:key:zExample
did resolve did:key:zExample

# Public JSON: {"message":"<unpadded base64url bytes>","signature":"<compact hex>"}
did verify-signature --did did:key:zExample < signature.json

# Public JSON on stdin; the expected DID must be obtained independently.
did quantum verify-identity --did did:quant:zExample --portable < public-identity.json
did quantum verify-signature --did did:quant:zExample --portable < signature.json
```

In this repository, run the same commands with `yarn did` instead of `did`.
Classical verification supports the built-in resolver methods and verifies
compact secp256k1 signatures with SHA-256. App-specific registry configuration
is not loaded by the CLI. The first quantum command reads the public identity
object. The second reads
`{"identity": <public identity>, "message": "<unpadded base64url bytes>",
"signature": <hybrid signature>}`. Both print `{"valid":true}` or
`{"valid":false}`; invalid data or verification failure exits nonzero. Use
`--portable` only when explicitly choosing the JavaScript backend.

The quantum profile is experimental and not production-ready. These commands
do not establish trust in a DID, implement rotation, or authenticate message
context; see the [experimental profile](https://github.com/local-hosting/did/blob/main/docs/spec/quantum-experimental.md).
Do not pass recovery phrases or private keys to the CLI.

## Install

```bash
yarn add @local-hosting/did
# or: npm install @local-hosting/did
```

## Docs

- Standards index: [github.com/local-hosting/did/blob/main/docs/README.md](https://github.com/local-hosting/did/blob/main/docs/README.md)
- TypeScript adoption: [js-consumer-adoption.md](https://github.com/local-hosting/did/blob/main/docs/js-consumer-adoption.md)
- Security (parse vs verify): [SECURITY.md](https://github.com/local-hosting/did/blob/main/SECURITY.md)

## License

MPL-2.0