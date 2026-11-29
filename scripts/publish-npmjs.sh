#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=publish-registry.sh
source "${root}/scripts/publish-registry.sh"
pkg="${root}/packages/js"
cd "${pkg}"
version="$(node -p "require('./package.json').version")"
name="$(node -p "require('./package.json').name")"
registry="https://registry.npmjs.org"
if publish_registry_version_exists "${name}" "${version}" "${registry}"; then
  echo "publish-npmjs: ${name}@${version} already on npmjs; skip"
  exit 0
fi
if [[ -z "${NODE_AUTH_TOKEN:-}" ]] && [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
  if ! npm whoami --registry="${registry}" >/dev/null 2>&1; then
    echo "publish-npmjs: use GitHub Actions Trusted Publishing, npm login, or NODE_AUTH_TOKEN" >&2
    exit 1
  fi
fi
publish_args=(--access public --registry="${registry}" --@local-hosting:registry="${registry}")
if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
  publish_args+=(--provenance)
fi
set +e
publish_out="$(npm publish "${publish_args[@]}" 2>&1)"
publish_rc=$?
set -e
if ! publish_exit_if_duplicate_version publish-npmjs "${name}" "${version}" "${publish_out}" "${publish_rc}"; then
  exit "$publish_rc"
fi
echo "publish-npmjs OK"