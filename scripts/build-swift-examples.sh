#!/usr/bin/env bash
# Compile Swift example packages (CLI + macOS demo).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "Swift examples: CLI identity"
(cd "${ROOT}" && swift build --package-path examples/swift/cli)

echo "Swift examples: macOS demo"
(cd "${ROOT}" && swift build --package-path examples/swift/mac)

echo "Swift examples: OK"