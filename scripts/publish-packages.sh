#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=publish-registry.sh
source "${root}/scripts/publish-registry.sh"
pkg="${root}/packages/js"
cd "${pkg}"
version="$(node -p "require('./package.json').version")"
name="$(node -p "require('./package.json').name")"
registry="${NPM_CONFIG_REGISTRY:-https://npm.pkg.github.com}"
if publish_registry_version_exists "${name}" "${version}" "${registry}"; then
  echo "publish-packages: ${name}@${version} already on ${registry}; skip"
  exit 0
fi
if [[ -z "${NODE_AUTH_TOKEN:-}" ]]; then
  echo "publish-packages: set NODE_AUTH_TOKEN" >&2
  exit 1
fi
set +e
publish_out="$(npm publish --access public --registry="${registry}" 2>&1)"
publish_rc=$?
set -e
if ! publish_exit_if_duplicate_version publish-packages "${name}" "${version}" "${publish_out}" "${publish_rc}"; then
  exit "$publish_rc"
fi
echo "publish-packages OK"