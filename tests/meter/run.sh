#!/usr/bin/env bash
# obl-meter tests against the local stub. Run from the repo root, with a time limit:
#   timeout 580 tests/meter/run.sh
# Needs the patched binary (docs/build.md). Never reads .env, never calls a real API.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="$HOME/.bun/bin:$PATH"
cd "$root"
exec python3 tests/meter/test_meter.py "$@"
