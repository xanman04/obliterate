#!/usr/bin/env bash
# Install obl for the current user, or remove it.
#
#   scripts/install.sh [--prefix HOME_DIR] [--engine FILE]
#   scripts/install.sh --uninstall [--prefix HOME_DIR]
#
# Layout under HOME_DIR (default: your home from the password database):
#   .local/share/obl/versions/<version>/   everything the command needs, read-only code
#   .local/share/obl/versions/current      symlink to the active version
#   .local/bin/<command>                   symlink to versions/current/bin/obl
# The last 3 versions are kept; go back with: ln -sfn <version> ~/.local/share/obl/versions/current
# Uninstall removes the command and versions/. Settings, keys, projects, memory and the spend ledger are never touched.
set -euo pipefail
umask 022
root="$(cd "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/.." && pwd)"
home="" engine="" uninstall=0
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) home=$(realpath -e "${2:?}"); shift 2 ;;
    --engine) engine=$(realpath -e "${2:?}"); shift 2 ;;
    --uninstall) uninstall=1; shift ;;
    *) sed -n '2,6p' "$0" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" != 0 ] || { echo "run this as your normal user, not root" >&2; exit 2; }
[ -n "$home" ] || home=$(getent passwd "$(id -u)" | cut -d: -f6)
cmd=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("command") or "obl")' "$root/config/brand.json" 2>/dev/null || echo obl)
[[ "$cmd" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "bad command name in config/brand.json" >&2; exit 2; }
versions=$home/.local/share/obl/versions
bin=$home/.local/bin/$cmd

ours() { [ -L "$bin" ] && case "$(readlink "$bin")" in "$versions"/*) true ;; *) false ;; esac; }
if { [ -e "$bin" ] || [ -L "$bin" ]; } && ! ours; then
  echo "$bin exists and wasn't made by this installer; not touching it" >&2; exit 1
fi

if [ "$uninstall" = 1 ]; then
  if ours; then rm "$bin"; echo "removed $bin"; fi
  if [ -d "$versions" ]; then chmod -R u+w "$versions"; rm -r "$versions"; echo "removed $versions"; fi
  echo "kept: $home/.config/obl (settings, keys), $home/.local/share/obl (projects, memory), $home/.local/state/obl (spend ledger)"
  exit 0
fi

[ -n "$engine" ] || engine=$root/upstream/packages/cli/dist/cli-linux-x64/bin/obl
[ -x "$engine" ] || { echo "engine not built: $engine (see docs/build.md, or pass --engine FILE)" >&2; exit 1; }
base=$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import launcher; print(launcher.VERSION)' "$root")
[[ "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || { echo "bad version in config/brand.json" >&2; exit 2; }
# the content decides the version name, so installing a changed checkout never alters a version that is running
parsers=(); [ ! -d "$root/assets/parsers" ] || parsers=(assets/parsers)   # syntax grammars, when built
sum=$(cd "$root" && { find "${parsers[@]}" launcher config providers theme plugins prototypes/sandbox bin scripts/install.sh -type f \
        ! -path '*/__pycache__/*' ! -path '*/work*/*' ! -name '*.before-*' -print0 | sort -z | xargs -0 sha256sum; sha256sum < "$engine"; } | sha256sum | cut -c1-10)
version=$base-$sum
dest=$versions/$version
mkdir -p "$versions" "$home/.local/bin"
if [ ! -d "$dest" ]; then
  tmp=$(mktemp -d "$versions/.new-XXXXXX")
  trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT
  mkdir -p "$tmp"/{bin,launcher,config,providers,theme,plugins,engine,prototypes/sandbox/approval,prototypes/sandbox/shim}
  cp "$root/bin/obl" "$tmp/bin/obl"
  cp "$root"/launcher/*.py "$tmp/launcher/"
  cp "$root"/config/*.json "$tmp/config/"
  cp "$root"/providers/*.toml "$tmp/providers/"
  cp "$root"/theme/*.json "$tmp/theme/"
  for p in "$root"/plugins/*; do [ -e "$p" ] && cp -rL "$p" "$tmp/plugins/"; done
  find "$tmp/plugins" -name '*.before-*' -prune -exec rm -rf {} +
  [ ! -d "$root/assets/parsers" ] || { mkdir "$tmp/assets"; cp -rL --reflink=auto "$root/assets/parsers" "$tmp/assets/parsers"; }
  s=$root/prototypes/sandbox
  cp "$s"/{obl-sandbox-run,control-watcher.py,broker-git.py,fdpath.py} "$tmp/prototypes/sandbox/"
  cp "$s/shim/git" "$tmp/prototypes/sandbox/shim/"
  cp "$s"/approval/{approval_common.py,approval_client.py,approval-service.py,escalation-broker.py,enter.py,obl-approve,obl-escalate} "$tmp/prototypes/sandbox/approval/"
  cp --reflink=auto "$engine" "$tmp/engine/obl"; chmod 755 "$tmp/engine/obl"
  python3 -I -m compileall -q -d "$dest/launcher" "$tmp/launcher"
  chmod -R a-w "$tmp"; chmod u+w "$tmp"
  mv -T "$tmp" "$dest"; chmod u-w "$dest"
  trap - EXIT
fi
ln -sfn "$version" "$versions/.current-new" && mv -T "$versions/.current-new" "$versions/current"
ln -sfn "$versions/current/bin/obl" "$bin"
# keep the 3 newest; a version a running session uses is never removed
n=0
while IFS= read -r v; do
  [ "$v" = "$version" ] && continue
  n=$((n+1)); [ "$n" -gt 2 ] || continue
  if grep -qsF "$versions/$v/" /proc/[0-9]*/cmdline; then continue; fi
  chmod -R u+w "${versions:?}/$v"; rm -r "${versions:?}/$v"; echo "removed old version $v"
done < <(find "$versions" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -printf '%T@ %f\n' | sort -rn | cut -d' ' -f2-)
echo "installed $version"
echo "command: $bin"
case ":$PATH:" in *":$home/.local/bin:"*) ;; *) echo "note: $home/.local/bin isn't in your PATH" ;; esac
echo "next: cd into a project, then: $cmd key set && $cmd"
