# Socket supply-chain scans in CI

This repo uses the **Socket GitHub App** on **localhosting**. PRs show **Socket Security: Pull Request Alerts** and **Socket Security: Project Report** check runs. Repo config: [`socket.yml`](../socket.yml).

## Block merges on alerts

Require **Socket Security: Pull Request Alerts** (and **ci**) on `main` branch protection. Set Critical/High policies to **Error** in the [Socket dashboard](https://socket.dev/dashboard) when ready to enforce.

Do not add the Python `socketcli` GitHub Action here if the app is installed — see [Socket scan from CI/CD](https://docs.socket.dev/docs/sca-ci).

## Published package vs repo scan

| Target | What Socket grades |
| --- | --- |
| npm `@local-hosting/did@x.y.z` | Tarball runtime deps (`@noble/*`, `@scure/*`, `buffer`) + registry metadata |
| `did@main` (org SBOM) | Full lockfile including Vitest, TypeScript, Vite |

Bump dev deps to clear org alerts; bump semver releases for npm page maintenance signals.

See also [npm-publish.md](./npm-publish.md).