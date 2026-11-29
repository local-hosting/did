#!/usr/bin/env bash
# Shared helpers for idempotent publish scripts (source, do not execute).

publish_registry_version_exists() {
  local name="$1"
  local version="$2"
  local registry="$3"
  local enc_name enc_ver
  enc_name="$(node -e 'console.log(encodeURIComponent(process.argv[1]))' "$name")"
  enc_ver="$(node -e 'console.log(encodeURIComponent(process.argv[1]))' "$version")"
  if curl -fsS "${registry%/}/${enc_name}/${enc_ver}" -o /dev/null 2>/dev/null; then
    return 0
  fi
  npm view "${name}@${version}" version --registry="${registry}" --workspaces=false >/dev/null 2>&1
}

publish_exit_if_duplicate_version() {
  local label="$1"
  local name="$2"
  local version="$3"
  local output="$4"
  local rc="$5"
  if [[ "$rc" -eq 0 ]]; then
    printf '%s\n' "$output"
    return 0
  fi
  if [[ "$output" == *"cannot publish over the previously published versions"* ]]; then
    echo "${label}: ${name}@${version} already on registry; skip (duplicate publish)"
    return 0
  fi
  printf '%s\n' "$output" >&2
  return "$rc"
}