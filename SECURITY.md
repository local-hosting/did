# Security

Report issues privately to the repository maintainers.

- **Parse ≠ authenticate** — syntactic DID parse success does not imply a valid key or signature.
- **Verify via VM** — prefer resolve → verification method → cryptographic verify for trust decisions.
- **`entityKindFromDidLoose`** — UI/labels only; do not use on auth paths.