# Consumer porting

Integration work happens on **`refactor/did`** branches in downstream app repos.

## Tests

DID/crypto **unit and parity tests** live in this repo (`packages/js/tests`, `packages/swift/Tests`). Downstream repos keep only wire adapters and product integration (e.g. grant `lockerDid` JSON).

## Lockstep bumps

1. Tag `@local-hosting/did` on GitHub Packages (security fixes → patch tag).
2. Open bump PR on the consumer `refactor/did` branch (`yarn up '@local-hosting/did@^x.y'`).
3. Run `yarn check` in **did**; run consumer **integration** slices only (DID unit tests live in did).
4. Renovate/Dependabot on consumer should target `@local-hosting/did` semver, not duplicate crypto in core.

Public npm: see [public-npm-phase2.md](./public-npm-phase2.md).