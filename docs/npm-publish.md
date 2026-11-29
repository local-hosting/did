# Publish `@local-hosting/did` on npmjs.com

**Order:** land [`socket.yml`](../socket.yml) and pass Socket + `ci` on `main` **before** the first public npm release (see [socket-ci.md](./socket-ci.md)).

**Default: GitHub Actions + [npm Trusted Publishing](https://docs.npmjs.com/trusted-publishers/) (OIDC).** No long-lived `NPM_TOKEN` for routine releases.

Published artifact: workspace **`packages/js`** (`@local-hosting/did`).

## One-time: bootstrap package name on npmjs.com

`@local-hosting/did` does not exist on npmjs until staged:

1. Merge publish workflow changes to `main`.
2. From repo root after `yarn check`:
   ```bash
   cd packages/js
   npm stage publish --access public \
     --registry=https://registry.npmjs.org \
     --@local-hosting:registry=https://registry.npmjs.org
   ```
3. Approve with 2FA:
   ```bash
   npm stage approve @local-hosting/did@<version>
   ```
   (`<version>` must match `packages/js/package.json`.)
4. [npmjs.com](https://www.npmjs.com) → **Packages** → **`@local-hosting/did`** → **Settings** → **Trusted publishing** → **GitHub Actions**:

   | Organization or user | Repository | Workflow filename |
   | --- | --- | --- |
   | `local-hosting` | `did` | `publish-npmjs.yml` |

5. Enable **Allow `npm publish`**. Finish the first OIDC publish within 2 days ([expiry doc](https://docs.npmjs.com/trusted-publishers/#trusted-publisher-configuration-expiry)).

`packages/js` **`repository.url`** must be `https://github.com/local-hosting/did` (with `"directory": "packages/js"`).

## CI release (npmjs)

1. Bump version in `packages/js/package.json` on `main`.
2. **Actions** → **Publish npmjs.com** → **Run workflow**, or push tag `v*`.

Publish runs root **`yarn check`** (vendor-neutral, audit, build, export validation, tests, pack layout) before `npm publish --provenance`.

Verify:

```bash
npm view @local-hosting/did version --registry=https://registry.npmjs.org
```

## GitHub Packages (optional mirror)

**Actions** → **Publish GitHub Packages** (or tag `v*` on `publish-packages.yml`). Same `yarn check` gate; uses `GITHUB_TOKEN` / org `TF_PACKAGES_TOKEN`.

## Consumers

Prefer public npmjs — no GitHub Packages token for install. Update app `.npmrc` only if you still pin `@local-hosting/*` to GH for other packages.

TS adoption: [js-consumer-adoption.md](./js-consumer-adoption.md).