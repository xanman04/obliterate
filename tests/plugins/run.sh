#!/usr/bin/env bash
# obl-memory / obl-lean tests. Run from the repo root, with a time limit (for example `timeout 600 tests/plugins/run.sh`).
# Needs the patched binary (docs/build.md), or OBL_BIN=<path>. Never reads .env, never calls a real API.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="$HOME/.bun/bin:$PATH"
cd "$root"
status=0
python3 -I tests/plugins/test_plugins.py "$@" || status=1
# core unit tests (bun test must run from this folder)
export OBL_TEST_TMP="${OBL_TEST_TMP:-$root/.dev/plugins-test}"
mkdir -p "$OBL_TEST_TMP"
(cd tests/plugins && bun test ./memory_core.test.ts ./lean_core.test.ts) || status=1
exit $status
