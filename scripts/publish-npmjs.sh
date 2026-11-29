#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
pkg="${root}/packages/js"
cd "${pkg}"
if [[ -z "${NODE_AUTH_TOKEN:-}" ]] && [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
  if ! npm whoami --registry=https://registry.npmjs.org >/dev/null 2>&1; then
    echo "publish-npmjs: use GitHub Actions Trusted Publishing, npm login, or NODE_AUTH_TOKEN" >&2
    exit 1
  fi
fi
publish_args=(--access public --registry=https://registry.npmjs.org --@local-hosting:registry=https://registry.npmjs.org)
if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
  publish_args+=(--provenance)
fi
npm publish "${publish_args[@]}"
echo "publish-npmjs OK"