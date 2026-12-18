#!/usr/bin/env bash
# Apply patches/*.patch in order to a clean checkout of the pinned OpenCode tag.
# Usage: scripts/apply-patches.sh [target-dir]   (default: upstream/)
# Fails loudly on a dirty tree, a wrong commit, or any patch that does not apply.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${1:-$root/upstream}"
pinned_tag="v2.5.1"
pinned_commit="d98c6c183c72d0f9aa66108721b2a27c04936df2"

fail() { echo "apply-patches: $*" >&2; exit 1; }

git -C "$target" rev-parse --git-dir >/dev/null 2>&1 || fail "$target is not a git checkout"

head="$(git -C "$target" rev-parse HEAD)"
[ "$head" = "$pinned_commit" ] || fail "HEAD is $head, expected $pinned_tag ($pinned_commit)"

[ -z "$(git -C "$target" status --porcelain --untracked-files=no)" ] \
  || fail "working tree has changes; run: git -C $target checkout -- ."

shopt -s nullglob
patches=("$root"/patches/*.patch)
[ "${#patches[@]}" -gt 0 ] || fail "no patches found in $root/patches"

# Apply the series in order; if one patch does not apply, the ones before it are undone again.
applied=()
rollback() {  # undo the patches applied so far, newest first; safe for paths with spaces
  local i
  for ((i = ${#applied[@]} - 1; i >= 0; i--)); do git -C "$target" apply -R "${applied[$i]}"; done
}
for patch in "${patches[@]}"; do
  if ! git -C "$target" apply --check "$patch"; then
    rollback
    fail "patch does not apply: $(basename "$patch") (series rolled back)"
  fi
  git -C "$target" apply "$patch"
  applied+=("$patch")
  echo "applied $(basename "$patch")"
done
echo "all ${#patches[@]} patches applied to $target"
