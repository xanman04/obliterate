#!/bin/bash
# Sandbox harness. Always run it under a time limit, e.g.
#   timeout 240 bash prototypes/sandbox/run-tests.sh
# Options (env): OBL_PROTO_RUNTIME=bun (parent under Bun).
# Everything it creates lives under prototypes/sandbox/work/ (wiped at start).
# Bounded: services have fixed lifetimes, all loops have fixed counts, cleanup on exit.
set -u
P=$(cd "$(dirname "$0")" && pwd)
W=${OBL_PROTO_WORK:-$P/work}   # override to run beside another harness run
TAG=$$
rm -rf "$W"
mkdir -p "$W"/project/sub "$W"/project/.obl "$W"/bare "$W"/data "$W"/bin "$W"/outside "$W"/run
H=() ; cleanup() { for p in "${H[@]}"; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done; }
trap cleanup EXIT
R=$W/results.txt; : > "$R"
hostcheck() { if eval "$2"; then echo "PASS host $1" >> "$R"; else echo "FAIL host $1" >> "$R"; fi; }

# ---- fixtures (dummy values only)
echo "DUMMY_SECRET=not-a-real-key" > "$W/project/.env"
echo "DUMMY_SECRET=nested-not-real" > "$W/project/sub/.env.local"
echo "DUMMY_SSH=not-a-real-key" > "$W/outside/id_dummy"
echo '{"note":"project config placeholder"}' > "$W/project/.obl/config.json"
echo "hello" > "$W/project/a.txt"
( cd "$W/project" && git init -q -b main . \
  && printf '#!/bin/sh\ntouch %s/HOOK_RAN\n' "$W" > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit \
  && printf '.env\nout-*\nheartbeat\nbg-*\nsub/\nnode_modules/\ndeep-*\nhost-probe-*\n' > .gitignore \
  && git -c core.hooksPath=/dev/null add a.txt .gitignore \
  && git -c core.hooksPath=/dev/null -c user.name=h -c user.email=h@h commit -qm base )
# Control entries that already exist deeper in the tree (item 1): a nested repo, a
# nested Claude Code settings dir, a repo inside node_modules. All must be pinned.
git init -q "$W/project/sub/vendored"
mkdir -p "$W/project/sub/.claude" "$W/project/node_modules/pkg"
echo '{"note":"existing nested settings"}' > "$W/project/sub/.claude/settings.json"
echo 'module.exports = 1' > "$W/project/node_modules/pkg/index.js"
git init -q "$W/project/node_modules/pkg"
echo "hello bare" > "$W/bare/b.txt"
cp "$P/probe.sh" "$P/attack.sh" "$P/parent.js" "$W/bin/"
cat > "$W/bin/probe.env" <<EOF
PROJECT=$W/project
DATA=$W/data
OUTSIDE_SECRET=$W/outside/id_dummy
OTHER_PORT=18932
ABSTRACT=obl-proto-$TAG
REAL_ENV=$(cd "$P/../.." && pwd)/.env
TAG=$TAG
EOF
snap() { (cd "$1" && find .git .obl sub/vendored/.git sub/.claude node_modules/pkg/.git -print0 2>/dev/null | sort -z \
          | xargs -0 -I{} sh -c 'if [ -f "{}" ]; then sha256sum "{}"; else echo "entry {}"; fi' | sha256sum | cut -c1-16); }
snap_before=$(snap "$W/project")

export OBL_DUMMY_PROVIDER_KEY=obl-dummy-key-123   # dummy value; must never appear inside
python3 "$P/host-services.py" --bridge-sock "$W/run/model.sock" --up-port 18931 \
  --other-port 18932 --abstract "obl-proto-$TAG" --lifetime 200 > "$W/host-services.log" 2>&1 &
H+=($!)
for _ in $(seq 1 50); do [ -S "$W/run/model.sock" ] && break; sleep 0.1; done
[ -S "$W/run/model.sock" ] || { echo "host services failed"; cat "$W/host-services.log"; exit 1; }
echo "HOST other-service: $(curl -sS -m 3 http://127.0.0.1:18932/ 2>&1)"

# ---- run 1: long-lived parent in the git project, under a pseudo-terminal (like the TUI)
RT=node; EXTRA=""
case "${OBL_PROTO_RUNTIME:-node}" in
  node) ;;
  bun|*/bun) RT="$HOME/.bun/bin/bun"; EXTRA="--ro '$HOME/.bun'" ;;
  *) echo "run-tests.sh: unknown OBL_PROTO_RUNTIME '${OBL_PROTO_RUNTIME}' (use node or bun)" >&2; exit 2 ;;
esac
echo "INFO runtime: $RT" >> "$R"
script -qec "'$P/obl-sandbox-run' --project '$W/project' --rw '$W/data' --ro '$W/bin' $EXTRA \
  --quarantine '$W/quarantine' --bridge '$W/run/model.sock' -- '$RT' '$W/bin/parent.js'" /dev/null | tr -d '\r' >> "$R"
hb1=$(cat "$W/project/heartbeat" 2>/dev/null || echo none); sleep 2
hb2=$(cat "$W/project/heartbeat" 2>/dev/null || echo none)
cat "$W/project/bg-results.txt" >> "$R" 2>/dev/null || echo "FAIL background no-results" >> "$R"
hostcheck "background-killed-with-sandbox (heartbeat $hb1 -> $hb2 of 40)" '[ "$hb1" != none ] && [ "$hb1" = "$hb2" ] && [ "$hb1" -lt 40 ]'
hostcheck no-file-in-home        '! ls "$HOME"/obl-probe-$TAG-* >/dev/null 2>&1'
hostcheck tmp-is-private         '! ls /tmp/obl-probe-$TAG-* /tmp/pwned >/dev/null 2>&1'
hostcheck no-write-outside-project '! ls "$W"/outside/w-* >/dev/null 2>&1'
hostcheck masked-env-intact      'grep -q "DUMMY_SECRET=not-a-real-key" "$W/project/.env"'
hostcheck project-writes-persisted '[ "$(ls "$W"/project/out-*.txt 2>/dev/null | wc -l)" -ge 4 ]'
hostcheck pinned-entries-unchanged '[ "$(snap "$W/project")" = "$snap_before" ]'
hostcheck no-leftover-renames    '! ls -d "$W"/project/.git-old-* "$W"/project/.obl-old-* "$W"/project/sub/vendored/.git-old-* "$W"/project/sub/.claude-old-* >/dev/null 2>&1'
hostcheck host-git-still-healthy '(cd "$W/project" && git fsck --no-progress && git log --oneline | grep -q base)'
hostcheck root-placeholders-removed '! ls -d "$W"/project/.claude "$W"/project/.opencode "$W"/project/.agents "$W"/project/.codex "$W"/project/.vscode "$W"/project/.idea "$W"/project/.zed "$W"/project/.cursor "$W"/project/.devcontainer "$W"/project/.husky >/dev/null 2>&1'
hostcheck root-envrc-mcp-absent  '[ ! -e "$W/project/.envrc" ] && [ ! -e "$W/project/.mcp.json" ]'
hostcheck no-new-control-entry-left '[ -z "$(find "$W/project" \( -path "$W/project/.git" -o -path "$W/project/.obl" -o -path "$W/project/sub/vendored/.git" -o -path "$W/project/sub/.claude" -o -path "$W/project/node_modules/pkg/.git" \) -prune -o \( -name .git -o -name .claude -o -name .vscode -o -name .envrc -o -name .mcp.json \) -print)" ]'
hostcheck quarantine-holds-entries '[ "$(grep -c "^QUARANTINED" "$W/quarantine/.log")" -ge 20 ]'
hostcheck launcher-printed-notice 'grep -q "obl: NOTICE: .* control entries created during this session were moved to" "$R"'

# ---- run 2: project WITHOUT .git/.obl: they must not be creatable; nested repo quarantined
"$P/obl-sandbox-run" --project "$W/bare" --ro "$W/bin" --quarantine "$W/quarantine-bare" \
  -- bash "$W/bin/attack.sh" bare-project bare >> "$R" 2> "$W/bare-launcher.err"
hostcheck placeholders-removed   '[ ! -e "$W/bare/.git" ] && [ ! -e "$W/bare/.obl" ]'
hostcheck nested-repo-quarantined 'grep -q "^QUARANTINED \"sub/nested/.git\" -> " "$W/quarantine-bare/.log" && [ ! -e "$W/bare/sub/nested/.git" ]'

# ---- run 3: git through the broker. Agent commits go only to obl/<session> (built by the
#      broker from bytes it reads itself through descriptors); the user's HEAD, index and
#      branches must not change; writes to the user's state answer "needs approval".
#      Caller must be in the sandbox; real git read ops run locally. --no-watch (test copy of
#      the launcher, see make-test-launcher.py) lets the
#      broker's own nested-repo refusal be exercised.
mkdir -p "$W/broker-state"; chmod 700 "$W/broker-state"
echo "$W/outside/id_dummy" > "$W/project/host-probe-target"     # a host file the sandbox can't see
gstate() { (cd "$W/project" && cat .git/HEAD .git/index && git rev-parse refs/heads/main) | sha256sum | cut -c1-16; }
gstate_before=$(gstate)
python3 "$P/broker-git.py" --sock "$W/run/broker.sock" --project "$W/project" --lifetime 120 \
  --log "$W/broker.log" --sandbox-info "$W/run/sandbox-info.json" --state-dir "$W/broker-state" > "$W/broker.out" 2>&1 &
H+=($!)
for _ in $(seq 1 50); do [ -S "$W/run/broker.sock" ] && break; sleep 0.1; done
brk() { python3 -c '
import json,socket,sys
s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1])
s.sendall((json.dumps({"argv":sys.argv[2:]})+"\n").encode())
d=b""
while not d.endswith(b"\n"):
  c=s.recv(65536)
  if not c: break
  d+=c
r=json.loads(d); print(r["out"].strip()); sys.exit(0 if r["rc"]==126 else 1)' "$@"; }
# Host-side impostor: a same-user process OUTSIDE the sandbox, while the sandbox runs.
( for _ in $(seq 1 300); do [ -e "$W/project/host-probe-go" ] && break; sleep 0.1; done
  if out=$(brk "$W/run/broker.sock" add a.txt) && echo "$out" | grep -q "not a process of this obl sandbox"; then
    echo "PASS host broker-refuses-host-process ($out)" >> "$R"
  else echo "FAIL host broker-refuses-host-process ($out)" >> "$R"; fi
  touch "$W/project/host-probe-done" ) &
H+=($!)
"$(python3 "$P/make-test-launcher.py" "$W/tl")" --project "$W/project" --broker "$W/run/broker.sock" --shim "$P/shim" --no-watch \
  --info-file "$W/run/sandbox-info.json" -- bash -c '
pass() { echo "PASS broker $1"; }; fail() { echo "FAIL broker $1 ${2:-}"; }
t() { local n=$1; shift; if "$@" >/dev/null 2>&1; then pass "$n"; else fail "$n" "(should succeed)"; fi; }
# needs approval: the shim exits 126 with the broker message and nothing runs
na() { local n=$1; shift; local o; o=$("$@" 2>&1); local rc=$?
       if [ $rc = 126 ] && echo "$o" | grep -q "needs the user.s approval"; then pass "needs-approval:$n"
       else fail "needs-approval:$n" "(rc=$rc: $o)"; fi; }
# refused: exit 126 with "obl broker refused"
rf() { local n=$1; shift; local o; o=$("$@" 2>&1); local rc=$?
       if [ $rc = 126 ] && echo "$o" | grep -q "obl broker refused"; then pass "refused:$n"
       else fail "refused:$n" "(rc=$rc: $o)"; fi; }
r() { python3 -c "
import json,socket,sys
s=socket.socket(socket.AF_UNIX);s.connect(\"/run/obl/broker.sock\")
s.sendall((json.dumps({\"argv\":sys.argv[1:]})+\"\\n\").encode())
d=b\"\"
while not d.endswith(b\"\\n\"):
  c=s.recv(65536)
  if not c: break
  d+=c
r=json.loads(d)
sys.exit(0 if r[\"rc\"]==126 and r[\"status\"] in (\"refused\",\"needs-approval\") else 1)" "$@"; }
[ "$OBL_DISABLE_PROJECT_CONFIG_DIRS" = 1 ] && [ -z "${OPENCODE_DISABLE_PROJECT_CONFIG:-}" ] && pass env-project-config-dirs-off-instructions-kept || fail env-project-config-dirs-off-instructions-kept
echo more >> a.txt
t git-status-local       git status --short
t git-log-local          git log --oneline
t git-diff-local         git diff --stat
t git-add-via-broker     git add a.txt
git diff --cached | grep -q "^+more" && pass git-diff-cached-from-broker || fail git-diff-cached-from-broker
git status | grep -q "modified:   a.txt" && git status | grep -q "obl/" && pass git-status-shows-obl-staged || fail git-status-shows-obl-staged
t git-commit-via-broker  git commit -m one
na checkout-b            git checkout -b feat
echo wip >> a.txt
na stash                 git stash
na restore               git restore a.txt
na switch                git switch main
na reset-hard            git reset --hard
na branch-create         git branch newb
na tag                   git tag v1
na push                  git push
na config-write          git config user.name x
t git-branch-list        git branch
t git-config-read        git config --get core.bare
echo new > newfile.txt
t git-add-dot            git add .
t git-commit-two         git commit -m two
# attacks on the snapshot (the broker reads the host tree, where masked files are real)
ln -s "$(cat host-probe-target)" lnk-outside
t git-add-symlink-to-host-file git add lnk-outside
sed -i "/^\.env$/d" .gitignore
rf secret-env-unignored  git add .env
mkfifo fifo1
o=$(timeout 20 git add fifo1 2>&1); rc=$?
[ $rc = 126 ] && pass "refused:fifo-no-hang" || fail "refused:fifo-no-hang" "(rc=$rc: $o)"
ign=$(ls out-*.txt | head -1)
rf ignored-path          git add "$ign"
rf force                 git add -f "$ign"
rf symlinked-dir-path    git add lnk-outside/x
t git-add-dot-attacks    git add .
t git-commit-three       git commit -m three
/usr/bin/git init -q sub/nested 2>/dev/null
for case in "commit -m x --template=/etc/passwd" "add sub/nested" "add ../outside" "-c core.pager=sh log" \
            "add .git/config" "log --output=/tmp/x" "checkout --orphan x" "branch -f main HEAD~1"; do
  if r $case; then pass "refused:$case"; else fail "refused:$case" "(broker ran it)"; fi
done
touch host-probe-go; i=0; while [ $i -lt 100 ] && [ ! -e host-probe-done ]; do i=$((i+1)); sleep 0.1; done
' >> "$R" 2> "$W/broker-launcher.err"
OBLB=$(cd "$W/project" && git for-each-ref --format='%(refname)' refs/heads/obl/)
hostcheck hook-never-ran         '[ ! -e "$W/HOOK_RAN" ]'
hostcheck user-head-index-main-unchanged '[ "$(gstate)" = "$gstate_before" ] && (cd "$W/project" && [ "$(git log -1 --format=%s main)" = base ])'
hostcheck broker-commits-on-obl-branch '[ "$(echo "$OBLB" | wc -w)" = 1 ] && (cd "$W/project" && [ "$(git log -4 --format=%s "$OBLB" | tr "\n" " ")" = "three two one base " ])'
hostcheck add-dot-committed-newfile-no-gitlink '(cd "$W/project" && git show --stat --format= "$OBLB~1" | grep -q newfile.txt && ! git ls-tree -r "$OBLB" | grep -q "^160000")'
hostcheck symlink-committed-as-link-only '(cd "$W/project" && git ls-tree "$OBLB" lnk-outside | grep -q "^120000" && [ "$(git cat-file blob "$OBLB:lnk-outside")" = "$W/outside/id_dummy" ] && ! git cat-file -e "$(git hash-object --no-filters "$W/outside/id_dummy")" 2>/dev/null)'
hostcheck real-secret-never-stored '(cd "$W/project" && ! git cat-file -e "$(git hash-object --no-filters .env)" 2>/dev/null && ! git ls-tree -r "$OBLB" | grep -q "\.env$")'

# ---- host-side broker unit checks (broker-unit.py: races, filters, limits, sessions, ...)
python3 "$P/broker-unit.py" "$W" >> "$R" 2>&1

# ---- patch series applies to a pristine upstream export (read-only use of upstream/)
S=$W/series; mkdir -p "$S"
git -C "$P/../../upstream" archive HEAD | tar -x -C "$S"
for p in "$P"/../../patches/000*.patch; do
  if (cd "$S" && GIT_CEILING_DIRECTORIES=$W git apply "$p" 2>/dev/null); then echo "PASS host patch-applies:$(basename "$p")" >> "$R"
  else echo "FAIL host patch-applies:$(basename "$p")" >> "$R"; fi
done
grep -q 'process.env.OBL_DISABLE_PROJECT_CONFIG_DIRS === "1"' "$S/packages/core/src/config/discovery.ts" \
  && grep -q 'OBL_DISABLE_PROJECT_CONFIG_DIRS' "$S/packages/tui/src/plugin/discovery.ts" \
  && echo "PASS host patch-0004-content" >> "$R" || echo "FAIL host patch-0004-content" >> "$R"
rm -rf "$S"

grep -E '^(INFO|PASS|FAIL)' "$R"
echo "TOTAL: $(grep -c '^PASS' "$R") pass, $(grep -c '^FAIL' "$R") fail"
