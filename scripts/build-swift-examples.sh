#!/usr/bin/env bash
# Compile Swift example packages (CLI + macOS demo).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "Swift examples: CLI identity"
(cd "${ROOT}" && swift build --package-path examples/swift/cli)

if [[ "${SKIP_MAC_EXAMPLE:-}" == "1" ]]; then
  echo "Swift examples: macOS demo (skipped, SKIP_MAC_EXAMPLE=1)"
else
  echo "Swift examples: macOS demo"
  (cd "${ROOT}" && swift build --package-path examples/swift/mac)
fi

echo "Swift examples: OK"