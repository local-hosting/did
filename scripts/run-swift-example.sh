#!/usr/bin/env bash
# Run Swift examples from any cwd (paths are repo-root relative).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE_REL="${1:?usage: run-swift-example.sh <package-path-under-repo> [swift-run-args...]}"
shift

exec swift run --package-path "${ROOT}/${PACKAGE_REL}" "$@"