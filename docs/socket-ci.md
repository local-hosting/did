# Socket supply-chain scans in CI

This repo uses the **Socket GitHub App** on **localhosting**. PRs show **Socket Security: Pull Request Alerts** and **Socket Security: Project Report** check runs. Repo config: [`socket.yml`](../socket.yml).

## Block merges on alerts

### Required checks on `main` (enforced)

Branch protection on this repo requires **strict** up-to-date:

| Check | Source |
| --- | --- |
| `ci-ok` | [`ci.yml`](../.github/workflows/ci.yml) — aggregates `check` + `swift-fixtures` (path filters skip irrelevant jobs on PRs) |
| **Socket Security: Pull Request Alerts** | Socket GitHub App (`app_id` 156372) |

Socket runs on **every PR**; **Project Report** on `main` after merge is informational.

### Org policy

In [Socket → Policies](https://socket.dev/dashboard), set **Critical** / **High** to **Error** when failing alerts should block merges (use **Warn** while rolling out).

Canonical maintainer notes: [geokit `socket-ci.md`](https://github.com/local-hosting/waystone/blob/main/docs/socket-ci.md) (`gh api` snippet for other repos).

Do not add the Python `socketcli` GitHub Action here if the app is installed — see [Socket scan from CI/CD](https://docs.socket.dev/docs/sca-ci).

## Published package vs repo scan

| Target | What Socket grades |
| --- | --- |
| npm `@local-hosting/did@x.y.z` | Tarball runtime deps (`@noble/*`, `@scure/*`, `buffer`) + registry metadata |
| `did@main` (org SBOM) | Full lockfile including Vitest, TypeScript, Vite |

Bump dev deps to clear org alerts; bump semver releases for npm page maintenance signals.

See also [npm-publish.md](./npm-publish.md).

## Package on npm (published artifact)

After a release, score the **published** tarball (runtime graph), not only the repo SBOM:

```bash
socket login   # once; token needs packages:list
socket package score npm @local-hosting/did@<version> --markdown
```

Org dashboard: package page for [`@local-hosting/did`](https://socket.dev/npm/package/@local-hosting/did) and **Project Report** on `main` (link from the latest **Socket Security: Project Report** check run on GitHub).

### Typical findings for this package

| Area | Notes |
| --- | --- |
| Runtime deps | `@noble/*`, `@scure/*` only (no npm `buffer`; portable `Uint8Array` as of 0.1.7) |
| Repo lockfile | Vitest/Vite dev toolchain — fix in dev bumps; does not ship on npm |
| `./testing` export | Vitest helpers; intended for consumer test harnesses, not app runtime |