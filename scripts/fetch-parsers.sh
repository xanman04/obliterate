#!/usr/bin/env bash
# Download the tree-sitter grammars (wasm) and highlight queries the interface uses into assets/parsers/.
#
#   scripts/fetch-parsers.sh                 fetch what is missing, check everything against SHA256SUMS
#   scripts/fetch-parsers.sh --verify        only check the files already there against SHA256SUMS
#   scripts/fetch-parsers.sh --update-sums   fetch everything again and rewrite SHA256SUMS (review the change first)
#
# Needs network and a patched upstream/ (after scripts/apply-patches.sh): the list of files comes from
# upstream/packages/tui/src/parsers-config.ts. Every download goes to a temporary directory first and is installed
# only when its sha256 matches the committed assets/parsers/SHA256SUMS. A mismatch, a file missing from the sums or a
# failed download is an error (exit 1) and the file is not installed. A file that is already present is checked too and
# is never overwritten by a different one. SHA256SUMS changes only with --update-sums.
# Licences: see assets/parsers/LICENSES.md.
#
# For tests: OBL_PARSER_LIST=FILE (lines "name url", file:// URLs allowed) replaces the list taken from upstream/, and
# OBL_PARSERS_DIR=DIR replaces assets/parsers.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${OBL_PARSERS_DIR:-$root/assets/parsers}"
sums="$out/SHA256SUMS"
export PATH="$HOME/.bun/bin:$PATH"

mode=fetch
case "${1:-}" in
  "") ;;
  --verify) mode=verify ;;
  --update-sums) mode=update ;;
  *) sed -n '2,6p' "$0" >&2; exit 2 ;;
esac
[ $# -le 1 ] || { sed -n '2,6p' "$0" >&2; exit 2; }

proto='=https'
[ -z "${OBL_PARSER_LIST:-}" ] || proto='=https,http,file'   # only when a test list is given

mkdir -p "$out"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/obl-parsers.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

declare -A want=()   # name -> sha256 from SHA256SUMS
if [ -f "$sums" ]; then
  while read -r sum name; do
    [ -n "$sum" ] || continue
    name="${name#\*}"
    [[ "$sum" =~ ^[0-9a-f]{64}$ && "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] \
      || { echo "fetch-parsers: bad line in $sums: $sum $name" >&2; exit 1; }
    want[$name]=$sum
  done < "$sums"
fi

hash_of() { sha256sum < "$1" | cut -d' ' -f1; }
bad=0
problem() { echo "fetch-parsers: $*" >&2; bad=$((bad+1)); }

if [ "$mode" = verify ]; then
  for name in "${!want[@]}"; do
    if [ ! -f "$out/$name" ]; then problem "missing: $name"
    elif [ "$(hash_of "$out/$name")" != "${want[$name]}" ]; then problem "MISMATCH: $name"; fi
  done
  for f in "$out"/*.wasm "$out"/*.scm; do
    [ -e "$f" ] || continue
    [ -n "${want[$(basename "$f")]:-}" ] || problem "unknown file (not in SHA256SUMS): $(basename "$f")"
  done
  [ "$bad" = 0 ] || { echo "$bad problem(s)" >&2; exit 1; }
  echo "${#want[@]} files match $sums"
  exit 0
fi

if [ -n "${OBL_PARSER_LIST:-}" ]; then
  list="$(cat "$OBL_PARSER_LIST")"
else
  list="$(cd "$root/upstream/packages/tui" && bun -e '
import { upstream, localName } from "./src/parsers-config.ts"
for (const p of upstream.parsers) {
  console.log(localName(p.filetype, "wasm", 0) + " " + p.wasm)
  for (const [kind, urls] of Object.entries(p.queries ?? {})) (urls as string[]).forEach((u, i) => console.log(localName(p.filetype, kind, i) + " " + u))
}')"
fi

declare -A got=()    # name -> sha256 of every file that is in place and was checked (or accepted by --update-sums)
installed=0 present=0
while read -r name url; do
  [ -n "${name:-}" ] || continue
  [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { problem "refusing odd file name: $name"; continue; }
  if [ "$mode" = fetch ] && [ -e "$out/$name" ]; then   # already there: check it, never replace it
    have="$(hash_of "$out/$name")"
    if [ -z "${want[$name]:-}" ]; then problem "unknown file (not in SHA256SUMS): $name"
    elif [ "$have" != "${want[$name]}" ]; then problem "MISMATCH, existing file kept as it is: $name (delete it to fetch again)"
    else got[$name]=$have; present=$((present+1)); fi
    continue
  fi
  if ! curl -fsSL --proto "$proto" --proto-redir "$proto" --connect-timeout 15 --max-time 120 -o "$tmp/$name" "$url"; then
    problem "download failed: $name $url"; rm -f "$tmp/$name"; continue
  fi
  have="$(hash_of "$tmp/$name")"
  if [ "$mode" = fetch ]; then
    if [ -z "${want[$name]:-}" ]; then problem "unknown file (not in SHA256SUMS), not installed: $name"; continue; fi
    if [ "$have" != "${want[$name]}" ]; then problem "MISMATCH, not installed: $name"; continue; fi
  fi
  cp "$tmp/$name" "$out/.$name.new" && mv -f "$out/.$name.new" "$out/$name"
  got[$name]=$have; installed=$((installed+1))
done <<< "$list"

if [ "$mode" = fetch ]; then
  for name in "${!want[@]}"; do   # in the sums but not in place: the download failed or upstream no longer lists it
    [ -n "${got[$name]:-}" ] || [ -e "$out/$name" ] || problem "missing: $name"
  done
else
  if [ "$bad" = 0 ]; then
    new="$tmp/SHA256SUMS.new"
    for name in $(printf '%s\n' "${!got[@]}" | LC_ALL=C sort); do echo "${got[$name]}  $name"; done > "$new"
    cp "$new" "$out/.SHA256SUMS.new" && mv -f "$out/.SHA256SUMS.new" "$sums"
    echo "rewrote $sums (${#got[@]} files)"
    for f in "$out"/*.wasm "$out"/*.scm; do
      [ ! -e "$f" ] || [ -n "${got[$(basename "$f")]:-}" ] || echo "note: $(basename "$f") is no longer listed upstream; delete it" >&2
    done
  else
    echo "fetch-parsers: SHA256SUMS left as it was because of the problems above" >&2
  fi
fi

echo "$installed installed, $present already present and correct, $bad problem(s)"
[ "$bad" = 0 ]
