#!/usr/bin/env bash
# Assemble obl's bundle directory (plugins/, themes/) that OBL_BUNDLE_DIR points at.
# Usage: scripts/make-bundle.sh [bundle-dir]   (default: dist/bundle)
# The bundle holds symlinks, for running the engine outside the sandbox during development. The launcher makes its own
# per-session copy (launcher/session.py, build_mount), because symlink targets don't exist inside the sandbox.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/dist/bundle}"
mkdir -p "$out/plugins" "$out/themes"
for f in "$root"/theme/*.json; do ln -sfn "$f" "$out/themes/$(basename "$f")"; done
# Plugins land here as each one is built: every entry in plugins/ is a plugin directory or file.
if [ -d "$root/plugins" ]; then
  for p in "$root"/plugins/*; do [ -e "$p" ] && ln -sfn "$p" "$out/plugins/$(basename "$p")"; done
fi
[ ! -d "$root/assets/parsers" ] || ln -sfn "$root/assets/parsers" "$out/parsers"   # syntax grammars
echo "bundle at $out"
