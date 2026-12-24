# JS examples

| Example | Role |
| --- | --- |
| [`identity/run.ts`](identity/run.ts) | CLI: identity, display (alias/name/color), shared-key AES, JWT |
| [`vault/run.ts`](vault/run.ts) | CLI: 2-of-3 Shamir split of the signing key; any two shares restore the DID |
| [`browser/`](browser/) | Same surfaces in the browser, plus a vault card (IndexedDB · sessionStorage · recovery copy) |

Shared: [`lib/consumer-demo.ts`](lib/consumer-demo.ts), [`lib/jwt-from-principal.ts`](lib/jwt-from-principal.ts), [`lib/shamir-vault.ts`](lib/shamir-vault.ts).
