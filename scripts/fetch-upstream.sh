#!/usr/bin/env bash
# Clone the pinned OpenCode release into upstream/ (not kept in this repository).
# Next steps: scripts/apply-patches.sh, then the build in docs/build.md.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tag="v2.5.1"
commit="d98c6c183c72d0f9aa66108721b2a27c04936df2"

[ ! -e "$root/upstream" ] || { echo "fetch-upstream: upstream/ already exists, nothing done" >&2; exit 1; }
# Clone under a temporary name and move it into place only when it is the right commit, so a failed or wrong
# download never leaves a half-done upstream/ behind and a retry just works.
tmp="$(mktemp -d "$root/.upstream-fetch.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
git clone --depth 1 --branch "$tag" "${OBL_UPSTREAM_URL:-https://github.com/anomalyco/opencode}" "$tmp/opencode"
got="$(git -C "$tmp/opencode" rev-parse HEAD)"
[ "$got" = "$commit" ] || { echo "fetch-upstream: $tag is $got, expected $commit" >&2; exit 1; }
mv -T "$tmp/opencode" "$root/upstream"
echo "upstream/ is at $tag"
