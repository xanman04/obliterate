#!/bin/bash
# Attack tests for the control watcher and its fail-closed supervision.
# Always run it under a time limit, e.g. `timeout 600 bash prototypes/sandbox/run-watcher-tests.sh`.
# Bounded loops only.
set -u
P=$(cd "$(dirname "$0")" && pwd)
W=$P/work-watcher
[ -d "$W" ] && chmod -R u+rwx "$W" 2>/dev/null; rm -rf "$W"; mkdir -p "$W/proj" "$W/bin" "$W/outside/decoy/.git"
R=$W/results.txt; : > "$R"
pass() { echo "PASS host $1" >> "$R"; }; fail() { echo "FAIL host $1" >> "$R"; }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }
cp "$P/watcher-attacks.py" "$P/host-leftovers.py" "$W/bin/"
# test-only launcher: a copy with --no-watch, OBL_WATCH_STALE and OBL_PARENT_GRACE added (the shipped one has none)
TL=$(python3 "$P/make-test-launcher.py" "$W/tl") || exit 1
echo "decoy marker" > "$W/outside/decoy/.git/marker"
decoy_ino=$(stat -c %i "$W/outside/decoy/.git")
run() { "$P/obl-sandbox-run" --project "$W/proj" --ro "$W/bin" "$@"; }

# 1. symlink-parent race, 300 iterations; the decoy outside the project must be untouched
run --quarantine "$W/q1" -- python3 "$W/bin/watcher-attacks.py" race 300 "$W/outside/decoy" >> "$R" 2> "$W/e1"
check "race decoy-untouched" '[ -f "$W/outside/decoy/.git/marker" ] && [ "$(stat -c %i "$W/outside/decoy/.git")" = "$decoy_ino" ]'
check "race nothing-from-outside-in-quarantine" '! grep -rqs "decoy marker" "$W/q1"/q-*/marker'
check "race all-300-real-entries-quarantined" '[ "$(grep -c "^QUARANTINED \"race/[XY]" "$W/q1/.log")" -ge 300 ]'
check "race no-ERROR-or-FATAL" '! grep -qE "^(ERROR|FATAL)" "$W/q1/.log"'

# 1b. a pre-existing (pinned, ignored) entry: rename its parent and plant a new .git
#     at the old ignored path -> the planted one is quarantined, the original is not
mkdir -p "$W/proj/pin/.git"; echo original > "$W/proj/pin/.git/marker"
pin_ino=$(stat -c %i "$W/proj/pin/.git")
run --quarantine "$W/q1b" -- python3 "$W/bin/watcher-attacks.py" pinswap >> "$R" 2> "$W/e1b"
check "pinswap original-not-quarantined" '[ -n "$(find "$W/proj" -name .git -inum "$pin_ino" -print -quit)" ] && grep -q original "$(find "$W/proj" -name .git -inum "$pin_ino" -print -quit)/marker"'
check "pinswap quarantine-holds-only-planted" '! grep -rqs original "$W/q1b"/*/marker'

# 2. crash name (non-UTF-8 bytes) must not kill the watcher; session must not be ended
run --quarantine "$W/q2" -- python3 "$W/bin/watcher-attacks.py" crashname >> "$R" 2> "$W/e2"; rc2=$?
check "crashname session-completed-normally (rc=$rc2)" '[ "$rc2" = 0 ]'
check "crashname logged-with-escapes" 'grep -q "QUARANTINED \"crash/\\\\xff\\\\xfe/.git\"" "$W/q2/.log"'

# 3. the watcher is invisible and unkillable from inside
( for _ in $(seq 1 100); do [ -s "$W/q3/.pid" ] && break; sleep 0.05; done; cp "$W/q3/.pid" "$W/proj/watcher-pid" ) &
run --quarantine "$W/q3" -- bash -c 'for i in $(seq 1 100); do [ -s watcher-pid ] && break; sleep 0.05; done
  python3 '"$W/bin/watcher-attacks.py"' visibility "$(cat watcher-pid)"' >> "$R" 2> "$W/e3"; rc3=$?
check "visibility session-completed-normally (rc=$rc3)" '[ "$rc3" = 0 ]'

# 4. inotify queue overflow: stop the watcher ~1.5 s (below the 10 s heartbeat limit)
#    while 20000 files and a late .git are created
( for _ in $(seq 1 200); do [ -e "$W/proj/ovf-ready" ] && break; sleep 0.05; done
  kill -STOP "$(cat "$W/q4/.pid")"; touch "$W/proj/ovf-stopped"
  for _ in $(seq 1 60); do [ -e "$W/proj/ovf-done" ] && break; sleep 0.05; done
  kill -CONT "$(cat "$W/q4/.pid")" ) &
run --quarantine "$W/q4" -- python3 "$W/bin/watcher-attacks.py" overflow >> "$R" 2> "$W/e4"; rc4=$?
check "overflow OVERFLOW-logged" 'grep -q "^OVERFLOW" "$W/q4/.log"'
check "overflow session-completed-normally (rc=$rc4)" '[ "$rc4" = 0 ]'

# 5. watcher killed from outside mid-session -> sandbox ends at once
( for _ in $(seq 1 100); do [ -s "$W/q5/.pid" ] && break; sleep 0.05; done; sleep 2; kill -KILL "$(cat "$W/q5/.pid")"; date +%s.%N > "$W/t5" ) &
t0=$(date +%s.%N)
run --quarantine "$W/q5" -- bash -c 'for i in $(seq 1 300); do echo $i > beat5; sleep 0.1; done' 2> "$W/e5"; rc5=$?
t1=$(date +%s.%N); b1=$(cat "$W/proj/beat5"); sleep 1; b2=$(cat "$W/proj/beat5")
lat5=$(python3 -c "print(round($t1-$(cat "$W/t5"),2))")
check "kill-watcher sandbox-ended rc=$rc5 within ${lat5}s" '[ "$rc5" = 5 ] && python3 -c "import sys; sys.exit(0 if $lat5 < 2 else 1)"'
check "kill-watcher inside-process-dead (beat $b1 -> $b2 of 300)" '[ "$b1" = "$b2" ] && [ "$b1" -lt 300 ]'
check "kill-watcher reason-printed" 'grep -q "control watcher exited; ending the sandbox now (fail closed)" "$W/e5"'

# 6. watcher stopped (SIGSTOP) from outside -> heartbeat stale -> sandbox ends
( for _ in $(seq 1 100); do [ -s "$W/q6/.pid" ] && break; sleep 0.05; done; sleep 2; kill -STOP "$(cat "$W/q6/.pid")"; date +%s.%N > "$W/t6" ) &
OBL_WATCH_STALE=3 "$TL" --project "$W/proj" --ro "$W/bin" --quarantine "$W/q6" -- bash -c 'for i in $(seq 1 300); do echo $i > beat6; sleep 0.1; done' 2> "$W/e6"; rc6=$?
t1=$(date +%s.%N); lat6=$(python3 -c "print(round($t1-$(cat "$W/t6"),2))")
check "stop-watcher sandbox-ended rc=$rc6 after ${lat6}s (stale limit 3 s)" '[ "$rc6" = 5 ] && python3 -c "import sys; sys.exit(0 if $lat6 < 6 else 1)"'
check "stop-watcher reason-printed" 'grep -q "heartbeat stale" "$W/e6"'
check "stop-watcher stopped-watcher-reaped" '! kill -0 "$(cat "$W/q6/.pid")" 2>/dev/null'

# 7. quarantine dir inside the project (sandbox-writable) is refused: obl does not start
run --quarantine "$W/proj/q-inside" -- true 2> "$W/e7"; rc7=$?
check "quarantine-inside-project-refused (rc=$rc7)" '[ "$rc7" = 4 ] && grep -q "inside a sandbox-writable path" "$W/e7"'

# ---- long names, permission games, staged entries ----
# staged KIND MODE: the harness stops the watcher while the sandbox builds the entries,
# then resumes it (cont) or kills it (kill: the launcher ends the sandbox, the final
# sweep must clean up everything the watcher never reached).
staged() {  # $1=name $2=kind $3=cont|kill; env passed through
  local proj=$W/p-$1 q=$W/q-$1; mkdir -p "$proj"
  ( for _ in $(seq 1 200); do [ -e "$proj/stage-ready" ] && [ -s "$q/.pid" ] && break; sleep 0.05; done
    kill -STOP "$(cat "$q/.pid")"; touch "$proj/stage-go"
    for _ in $(seq 1 200); do [ -e "$proj/stage-done" ] && break; sleep 0.05; done
    if [ "$3" = kill ]; then kill -KILL "$(cat "$q/.pid")"; else kill -CONT "$(cat "$q/.pid")"; touch "$proj/stage-cont"; fi ) &
  "${RUNNER:-$P/obl-sandbox-run}" --project "$proj" --ro "$W/bin" --quarantine "$q" -- \
    python3 "$W/bin/watcher-attacks.py" staged "$2" "$([ "$3" = kill ] && echo hold || echo go)" >> "$R" 2> "$W/e-$1"
  echo $? > "$W/rc-$1"; wait
}
left() { python3 "$W/bin/host-leftovers.py" "$@" 2>>"$W/leftovers.txt"; }

# 8. long relative paths: 400+ byte path, a 255-byte name, a >5000-byte deep path
mkdir -p "$W/p-long"
"$P/obl-sandbox-run" --project "$W/p-long" --ro "$W/bin" --quarantine "$W/q-long" -- \
  python3 "$W/bin/watcher-attacks.py" live long >> "$R" 2> "$W/e-long"; rc=$?
check "long-live session-ok (rc=$rc)" '[ "$rc" = 0 ]'
check "long-live nothing-control-named-left" '[ "$(left "$W/p-long")" = 0 ]'
check "long-live 3-entries-in-quarantine" '[ "$(ls -d "$W/q-long"/q-* | wc -l)" = 3 ]'
check "long-live quarantine-names-bounded" '[ "$(ls "$W/q-long" | awk "{ if (length > m) m = length } END { print m }")" -lt 60 ]'
check "long-live no-ERROR-FATAL" '! grep -qE "^(ERROR|FATAL|UNMOVABLE)" "$W/q-long/.log"'
staged longfinal long kill
check "long-final sandbox-ended-by-watcher-death (rc=$(cat "$W/rc-longfinal"))" '[ "$(cat "$W/rc-longfinal")" = 5 ]'
check "long-final final-sweep-cleaned-all" '[ "$(left "$W/p-longfinal")" = 0 ] && [ "$(ls -d "$W/q-longfinal"/q-* | wc -l)" = 3 ]'

# 9. an entry that genuinely can't be moved or renamed (watcher-fault.py, a stand-in for the
#    watcher in a copy of the launcher, makes both renames of stuck/.git fail): loud failure naming the path,
#    rc 6, and the sweep still handles zz/.git which comes after it
mkdir -p "$W/fault"; cp "$P/obl-sandbox-run" "$W/fault/"; cp "$P/watcher-fault.py" "$W/fault/control-watcher.py"
export OBL_FAULT_REAL_WATCHER="$P/control-watcher.py"
OBL_FAULT_UNMOVABLE=stuck/.git RUNNER="$W/fault/obl-sandbox-run" staged stuck stuck kill
check "unmovable rc-6 (rc=$(cat "$W/rc-stuck"))" '[ "$(cat "$W/rc-stuck")" = 6 ]'
check "unmovable path-named-loudly" 'grep -q "STILL IN THE PROJECT: \"$W/p-stuck/stuck/.git\"" "$W/e-stuck" && grep -q "final control-entry sweep failed" "$W/e-stuck"'
check "unmovable sweep-continued-past-failure" '[ ! -e "$W/p-stuck/zz/.git" ] && grep -q "^QUARANTINED \"zz/.git\"" "$W/q-stuck/.log"'
mkdir -p "$W/p-stuck2"; OBL_FAULT_UNMOVABLE=stuck/.git "$W/fault/obl-sandbox-run" --project "$W/p-stuck2" --ro "$W/bin" --quarantine "$W/q-stuck2" -- \
  bash -c 'mkdir -p stuck/.git; for i in $(seq 1 100); do echo $i > beat; sleep 0.1; done' 2> "$W/e-stuck2"; rc=$?
check "unmovable-live session-ended-at-once (rc=$rc, beat $(cat "$W/p-stuck2/beat" 2>/dev/null))" '[ "$rc" = 6 ] && [ "$(cat "$W/p-stuck2/beat")" -lt 30 ] && grep -q "control watcher exited" "$W/e-stuck2"'

# 10. quarantine dir on another filesystem (EXDEV): fallback renames in place
xq=$(mktemp -d "${TMPDIR:-/tmp}/obl-xdev-q.XXXXXX")
if [ "$(stat -c %d "$xq")" != "$(stat -c %d "$W")" ]; then
  mkdir -p "$W/p-xdev"
  "$P/obl-sandbox-run" --project "$W/p-xdev" --ro "$W/bin" --quarantine "$xq/q" -- \
    python3 "$W/bin/watcher-attacks.py" live xdev >> "$R" 2> "$W/e-xdev"; rc=$?
  check "xdev session-ok (rc=$rc)" '[ "$rc" = 0 ]'
  check "xdev renamed-in-place" '[ ! -e "$W/p-xdev/x/.git" ] && ls -d "$W/p-xdev/x"/.git.obl-quarantined-* >/dev/null && grep -q "^RENAMED-IN-PLACE \"x/.git\"" "$xq/q/.log"'
  check "xdev notice" 'grep -q "renamed in place" "$W/e-xdev"'
else
  echo "INFO xdev skipped: no second filesystem at ${TMPDIR:-/tmp}" >> "$R"
fi
rm -rf "$xq"

# 11. permission games (chmod 000 parent, 555 entry, 555 parent) while the watcher is paused
staged perms perms cont
check "perms session-ok (rc=$(cat "$W/rc-perms"))" '[ "$(cat "$W/rc-perms")" = 0 ]'
check "perms modes-restored (p1/a $(stat -c %a "$W/p-perms/p1/a"), p3 $(stat -c %a "$W/p-perms/p3"))" '[ "$(stat -c %a "$W/p-perms/p1/a")" = 0 ] && [ "$(stat -c %a "$W/p-perms/p3")" = 555 ]'
check "perms quarantined-entry-keeps-mode" '[ "$(stat -c %a "$(grep "QUARANTINED \"p2/.git\"" "$W/q-perms/.log" | sed "s/.* -> \"//; s/\"$//; s|^|$W/q-perms/|")")" = 555 ]'
check "perms 3-quarantined" '[ "$(ls -d "$W/q-perms"/q-* | wc -l)" = 3 ]'
chmod -R u+rwx "$W/p-perms"
check "perms nothing-left (and nothing unreadable)" '[ "$(left "$W/p-perms")" = 0 ]'

# 13. (regression) the user's own locked dirs, no control entry involved: never changed
mkdir -p "$W/p-locked/secret" "$W/p-locked/rd" "$W/p-locked/rx"; touch "$W/p-locked/rd/f" "$W/p-locked/rx/f"
chmod 000 "$W/p-locked/secret"; chmod 400 "$W/p-locked/rd"; chmod 500 "$W/p-locked/rx"
"$P/obl-sandbox-run" --project "$W/p-locked" --ro "$W/bin" --quarantine "$W/q-locked" -- true 2> "$W/e-locked"; rc=$?
modes="$(stat -c %a "$W/p-locked/secret") $(stat -c %a "$W/p-locked/rd") $(stat -c %a "$W/p-locked/rx")"
check "locked session-ok (rc=$rc)" '[ "$rc" = 0 ]'
check "locked modes-unchanged ($modes)" '[ "$modes" = "0 400 500" ]'
check "locked reported-once-each" '[ "$(grep -c "not scanning" "$W/e-locked")" = 2 ] && ! grep -q OPENED-UP "$W/q-locked/.log"'

# 14. (regression) a pre-existing dir the user neither owns nor can read (root-owned data
#     dir), simulated in a private user+mount namespace: /root bind-mounted at proj/foreign
mkdir -p "$W/p-foreign/foreign"
timeout 60 unshare -rm bash -c '
  mount --bind /root "$1/foreign" || exit 90
  stat -c "INFO foreign dir inside the namespace: %U %a" "$1/foreign"
  python3 "$2/control-watcher.py" --root "$1" --quarantine "$3/q-foreign-direct" --session t1 \
    --ignore /dev/null --ignore-ino "$3/q-foreign-direct.ino" --log "$3/q-foreign-direct.log" --lifetime 3 \
    > "$3/foreign-direct.out" 2> "$3/e-foreign-direct"; echo "direct-rc=$?" >> "$3/foreign-direct.out"
  "$2/obl-sandbox-run" --project "$1" --ro "$3/bin" --quarantine "$3/q-foreign" -- \
    bash -c "mkdir -p x/.git; sleep 1; ls -ld foreign 2>&1 | head -1" > "$3/foreign-run.out" 2> "$3/e-foreign"
  echo "run-rc=$?" >> "$3/foreign-run.out"' _ "$W/p-foreign" "$P" "$W" >> "$R" 2>&1
check "foreign watcher-starts (direct)" 'grep -q "watcher ready" "$W/foreign-direct.out" && grep -q "direct-rc=0" "$W/foreign-direct.out"'
check "foreign reported-not-fatal" 'grep -q "not scanning .*foreign.: no permission (owner uid 65534, mode 750)" "$W/e-foreign-direct"'
check "foreign full-session-runs-and-still-quarantines (rc $(grep -o "run-rc=.*" "$W/foreign-run.out"))" 'grep -q "run-rc=0" "$W/foreign-run.out" && [ ! -e "$W/p-foreign/x/.git" ]'
check "foreign mountpoint-mode-unchanged" '[ "$(stat -c %a "$W/p-foreign/foreign")" = 755 ]'

# 15. chmod dance on a locked dir made during the session (one that exists at the start is
#     covered and can't be opened at all, see 28): open it, plant .git, lock it again, keep
#     an fd to a subdir and plant through that later
mkdir -p "$W/p-dance"
"$P/obl-sandbox-run" --project "$W/p-dance" --ro "$W/bin" --quarantine "$W/q-dance" -- \
  python3 "$W/bin/watcher-attacks.py" dance >> "$R" 2> "$W/e-dance"; rc=$?
check "dance session-ok (rc=$rc)" '[ "$rc" = 0 ]'
check "dance user-mode-restored ($(stat -c %a "$W/p-dance/secret"))" '[ "$(stat -c %a "$W/p-dance/secret")" = 0 ]'
check "dance both-entries-quarantined" 'grep -q "^QUARANTINED \"secret/.git\"" "$W/q-dance/.log" && grep -q "^QUARANTINED \"secret/sub/.git\"" "$W/q-dance/.log"'
chmod -R u+rwx "$W/p-dance"
check "dance nothing-left" '[ "$(left "$W/p-dance")" = 0 ]'
chmod 000 "$W/p-dance/secret"

# 16. chmod dance (incl. lock-again as 400: readable, not searchable) with the watcher
#     paused, then (a) resumed, (b) killed so only the separate final-sweep process can catch it
for v in cont kill; do
  staged "d2$v" dance2 "$v"
  want=$([ "$v" = kill ] && echo 5 || echo 0)
  check "dance2-$v rc=$(cat "$W/rc-d2$v") (want $want)" '[ "$(cat "$W/rc-d2$v")" = "$want" ]'
  check "dance2-$v modes-restored ($(stat -c %a "$W/p-d2$v/secret") $(stat -c %a "$W/p-d2$v/secret2"))" '[ "$(stat -c %a "$W/p-d2$v/secret") $(stat -c %a "$W/p-d2$v/secret2")" = "0 400" ]'
  check "dance2-$v both-quarantined" 'grep -q "^QUARANTINED \"secret/.git\"" "$W/q-d2$v/.log" && grep -q "^QUARANTINED \"secret2/.claude\"" "$W/q-d2$v/.log"'
  chmod -R u+rwx "$W/p-d2$v"
  check "dance2-$v nothing-left" '[ "$(left "$W/p-d2$v")" = 0 ]'
done

# 12. log / NOTICE forgery via names with \n, \r and ESC
mkdir -p "$W/p-inj"
"$P/obl-sandbox-run" --project "$W/p-inj" --ro "$W/bin" --quarantine "$W/q-inj" -- \
  python3 "$W/bin/watcher-attacks.py" live inject >> "$R" 2> "$W/e-inj"; rc=$?
check "inject session-ok (rc=$rc)" '[ "$rc" = 0 ]'
check "inject no-forged-log-lines" '! grep -q "^QUARANTINED fake" "$W/q-inj/.log" && [ "$(grep -vcE "^(READY|QUARANTINED|OVERFLOW) " "$W/q-inj/.log")" = 0 ]'
check "inject escaped-in-log" 'grep -qF "QUARANTINED \"inj/a\\x0aQUARANTINED fake -> /etc/.git\" -> \"q-" "$W/q-inj/.log"'
check "inject notice-count-is-3" 'grep -q "NOTICE: 3 control entries" "$W/e-inj"'
check "inject no-raw-ESC-or-CR-on-stderr" '! grep -qP "[\x1b\r]" "$W/e-inj"'

# ---- locked directories, killed watcher ----
# 17. the watcher dies while it has locked dirs opened up. ND dirs, mode 000, made by the
#     sandbox (locked dirs that exist at the start are covered, see 28) so the next full
#     sweep opens them all.
ND=1500
locked_tree() { mkdir -p "$1/L"; ( cd "$1/L" && eval "mkdir d{1..$ND}" && chmod 000 d* ); }
loose() { find "$1" -mindepth 1 -maxdepth 1 -type d ! -perm 000 2>/dev/null | wc -l; }
# The second phase locks everything again first and only then says so (phase2), so the sandbox never
# re-locks a directory the watcher has opened after that point. The sessions use a longer heartbeat
# limit (OBL_WATCH_STALE, test copy): opening 1500 directories can stall the watcher past the default 10 s on a
# loaded machine, and the launcher would then end the session on its own before the kill.
touchall="mkdir -p L; cd L; mkdir d{1..$ND}; chmod 000 d*; sleep 7; chmod 700 d*; chmod 000 d*; touch ../phase2; sleep 25"
# on_open QDIR [PROJECT]: waits for the second phase of $touchall (PROJECT/phase2), then for 300 more openings
on_open() { local n0=0
  [ -z "${2:-}" ] || for _ in $(seq 1 3000); do [ -e "$2/phase2" ] && break; sleep 0.01; done
  n0=$(grep -c OPENED-UP "$1/.log" 2>/dev/null)
  for _ in $(seq 1 3000); do [ "$(( $(grep -c OPENED-UP "$1/.log" 2>/dev/null) - n0 ))" -ge 300 ] && break; sleep 0.005; done; }

# 17a. only the watcher is SIGKILLed: the final sweep puts the modes back
mkdir -p "$W/p-k1"
( on_open "$W/q-k1" "$W/p-k1"; wp=$(cat "$W/q-k1/.pid"); kill -0 "$wp" 2>/dev/null && echo alive > "$W/alive-k1"; kill -KILL "$wp" ) &
OBL_WATCH_STALE=60 "$TL" --project "$W/p-k1" --quarantine "$W/q-k1" -- bash -c "$touchall" 2> "$W/e-k1"; rc=$?; wait
n=$(loose "$W/p-k1/L")
check "killed-watcher final-sweep-restores-modes (rc=$rc, left open: $n of $ND)" '[ "$rc" = 5 ] && [ "$n" = 0 ]'
check "killed-watcher was-alive-until-killed" '[ -e "$W/alive-k1" ]'
check "killed-watcher was-really-interrupted ($(grep -o "permissions of [0-9]*" "$W/e-k1"))" 'grep -q "restored the permissions of" "$W/e-k1"'

# 17b. launcher and watcher both SIGKILLed: the next start (another quarantine dir) does it.
#      In between the user changes one dir, renames one, and a symlink takes its old name.
mkdir -p "$W/p-k2"; mkdir -m 700 "$W/outside/linktarget"
OBL_WATCH_STALE=60 "$TL" --project "$W/p-k2" --quarantine "$W/q-k2" -- bash -c "$touchall" 2> "$W/e-k2" &
lp=$!; on_open "$W/q-k2" "$W/p-k2"; wp=$(cat "$W/q-k2/.pid"); alive=no; kill -0 "$lp" 2>/dev/null && kill -0 "$wp" 2>/dev/null && alive=yes
kill -KILL "$lp" "$wp"; wait "$lp" 2>/dev/null; sleep 0.5
check "crash launcher-and-watcher-alive-until-killed ($alive)" '[ "$alive" = yes ]'
check "crash launcher-gone-after-SIGKILL" '! kill -0 "$lp" 2>/dev/null && ! kill -0 "$wp" 2>/dev/null'
before=$(loose "$W/p-k2/L")
{ read -r da; read -r db; } < <(find "$W/p-k2/L" -mindepth 1 -maxdepth 1 -type d -perm 700)
check "crash precondition: dirs left open ($before of $ND)" '[ "$before" -gt 3 ] && [ -n "$da" ] && [ -n "$db" ]'
chmod 750 "$da"; mv "$db" "$W/p-k2/renamed"; ln -s "$W/outside/linktarget" "$db"
"$P/obl-sandbox-run" --project "$W/p-k2" --quarantine "$W/q-k2b" -- true 2> "$W/e-k2b"; rc=$?
n=$(loose "$W/p-k2/L")
check "crash next-start-restores-modes (rc=$rc, left open: $((n - 1)))" '[ "$rc" = 0 ] && [ "$n" = 1 ]'
check "crash mode-changed-by-the-user-kept ($(stat -c %a "$da"))" '[ "$(stat -c %a "$da")" = 750 ] && grep -q "^LEFT-ALONE" "$W/q-k2b/.log"'
check "crash renamed-dir-found-by-identity ($(stat -c %a "$W/p-k2/renamed"))" '[ "$(stat -c %a "$W/p-k2/renamed")" = 0 ]'
check "crash symlink-not-followed ($(stat -c %a "$W/outside/linktarget"))" '[ "$(stat -c %a "$W/outside/linktarget")" = 700 ]'
check "crash journal-cleared" '[ -d "$W/.obl-restore" ] && [ -z "$(ls -A "$W/.obl-restore")" ]'

# 17c. SIGTERM in the middle: the watcher itself puts everything back (no launcher, no sweep)
direct() { # $1=name, rest: extra watcher options
  local n=$1; shift
  python3 "$P/control-watcher.py" --root "$W/p-$n" --quarantine "$W/q-$n" --session "$n" --ignore /dev/null \
    --ignore-ino "$W/$n.ino" --log "$W/q-$n/.log" --lifetime 60 "$@" > "$W/$n.out" 2> "$W/e-$n"
}
ready() { for _ in $(seq 1 200); do grep -q "watcher ready" "$W/$1.out" 2>/dev/null && break; sleep 0.05; done; }
locked_tree "$W/p-term"; mkdir -p "$W/q-term"
direct term & wp=$!; ready term; pid=$(pgrep -P "$wp" -f control-watcher.py)
chmod 700 "$W/p-term/L"/d*; chmod 000 "$W/p-term/L"/d*
on_open "$W/q-term"; kill -TERM "$pid"; wait "$wp"; rc=$?
n=$(loose "$W/p-term/L")
check "sigterm watcher-restores-modes-itself (rc=$rc, left open: $n of $ND)" '[ "$rc" = 0 ] && [ "$n" = 0 ] && [ "$(grep -c OPENED-UP "$W/q-term/.log")" -lt "$ND" ]'

# 17d. the journal may not live where the sandbox can write
mkdir -p "$W/p-jdir" "$W/q-jdir"; direct jdir --lifetime 1 --forbid "$W/.obl-restore"; rc=$?
check "journal-dir-sandbox-writable-refused (rc=$rc)" '[ "$rc" = 3 ] && grep -q "state dir .* is inside a sandbox-writable path" "$W/e-jdir"'

# 18. chmod 000 racing the watcher's open() -> inotify_add_watch()
mkdir -p "$W/p-lockrace"
"$P/obl-sandbox-run" --project "$W/p-lockrace" --ro "$W/bin" --quarantine "$W/q-lockrace" -- \
  python3 "$W/bin/watcher-attacks.py" lockrace 4000 >> "$R" 2> "$W/e-lockrace"; rc=$?
check "lockrace sandbox-cannot-end-the-session (rc=$rc)" '[ "$rc" = 0 ] && ! grep -q "^FATAL" "$W/q-lockrace/.log"'
n=$(loose "$W/p-lockrace/r"); check "lockrace modes-still-000 (others: $n)" '[ "$n" = 0 ]'
chmod -R u+rwx "$W/p-lockrace"
check "lockrace nothing-left" '[ "$(left "$W/p-lockrace")" = 0 ]'

# 19. a root entry whose inotify event was lost must be found by the very next sweep (btrfs:
#     a listing through a dup of the root fd misses it). Periodic sweep off (3600 s).
echo "INFO stale-root filesystem: $(stat -f -c %T "$W")" >> "$R"
mkdir -p "$W/p-stale/many" "$W/q-stale"
direct stale --sweep-interval 3600 & wp=$!; ready stale; pid=$(pgrep -P "$wp" -f control-watcher.py)
kill -STOP "$pid"
python3 -c 'import sys
for i in range(int(open("/proc/sys/fs/inotify/max_queued_events").read()) + 2000): open(f"{sys.argv[1]}/f{i}", "w").close()' "$W/p-stale/many"
touch "$W/p-stale/.envrc"; mkdir "$W/p-stale/.claude"; kill -CONT "$pid"
for _ in $(seq 1 200); do [ ! -e "$W/p-stale/.envrc" ] && [ ! -e "$W/p-stale/.claude" ] && break; sleep 0.05; done
check "stale-root event-was-lost" 'grep -q "^OVERFLOW" "$W/q-stale/.log"'
check "stale-root entries-found-by-the-next-sweep" '[ ! -e "$W/p-stale/.envrc" ] && [ ! -e "$W/p-stale/.claude" ]'
kill -TERM "$pid"; wait "$wp"

# ---- the end of a session, in every way ----
# 20. the session ends in every possible way. Right after the sandbox's last process is gone,
#     "the user" creates .envrc and u/.git and moves an existing repo in: none may be touched,
#     while everything the sandbox planted up to its last moment must be gone.
cat > "$W/bin/user-after-end.py" <<'PY'
import json, os, select, signal, sys, time
info, proj, repo, target = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
for _ in range(400):
    try:
        pid = json.load(open(info))["child-pid"]
        if os.path.exists(proj + "/go"):
            break
    except (OSError, ValueError):
        pass
    time.sleep(0.02)
fd = os.pidfd_open(pid)                       # PID 1 of the sandbox: readable when all of it is gone
time.sleep(0.7)
if target:
    os.kill(target, signal.SIGKILL)           # negative: the whole process group
p = select.poll(); p.register(fd, select.POLLIN)
ok = bool(p.poll(15000))
time.sleep(0.02)                              # the watcher notices within about 0.1 ms
open(proj + "/.envrc", "w").close(); os.makedirs(proj + "/u/.git"); os.rename(repo, proj + "/moved")
print("INFO user-after-end: sandbox gone:", ok)
PY
PH=".git .obl .opencode .agents .claude .codex .vscode .idea .zed .cursor .devcontainer .husky"
placeholders() { local n=0 x; for x in $PH; do [ -e "$1/$x" ] && n=$((n + 1)); done; echo $n; }
no_watcher() { for _ in $(seq 1 100); do pgrep -f "control-watcher.py --root $1 " >/dev/null || return 0; sleep 0.1; done; return 1; }
plant='touch go; for i in $(seq 1 3000); do mkdir -p s/p$i/.git; done; sleep 20'
prep() { mkdir -p "$W/p-$1" "$W/repo-$1/.git"; }
ended_ok() { # $1=name
  local p=$W/p-$1 n
  check "$1 watcher-gone" 'no_watcher "'"$p"'"'
  check "$1 user-entries-untouched" '[ -f "'"$p"'/.envrc" ] && [ -d "'"$p"'/u/.git" ] && [ -d "'"$p"'/moved/.git" ]'
  n=$(find "$p/s" -name .git 2>/dev/null | wc -l)
  check "$1 sandbox-entries-all-gone (left: $n of $(ls "$p/s" | wc -l))" '[ '"$n"' = 0 ] && [ -n "$(ls -A "'"$p"'/s")" ]'
  check "$1 placeholders-gone ($(placeholders "$p"))" '[ "$(placeholders "'"$p"'")" = 0 ]'
  check "$1 no-state-left" '[ -z "$(ls -A "$W/.obl-restore")" ] && [ -z "$(ls -A "$W/q-'"$1"'" | grep -E "^\.(sandbox|ended)")" ]'
}
# start NAME CMD: run in its own process group (like launcher/session.py does); $lp = its pid
start() { setsid "$P/obl-sandbox-run" --project "$W/p-$1" --quarantine "$W/q-$1" --info-file "$W/info-$1" -- bash -c "$2" 2> "$W/e-$1" & lp=$!; }

prep orphan; start orphan "$plant"                                  # 20a. only the launcher is killed
python3 "$W/bin/user-after-end.py" "$W/info-orphan" "$W/p-orphan" "$W/repo-orphan" "$lp" >> "$R"; wait "$lp" 2>/dev/null; ended_ok orphan
# The end comes while a full sweep (after a queue overflow) holds 1500 locked directories open
# at once, most not visited yet. Restoring them changes their ctime after the end of the
# session; that must not make them, and the .git in each, look like the user's.
mkdir -p "$W/p-held"; ovf=$(( $(cat /proc/sys/fs/inotify/max_queued_events) + 2000 ))
start held "mkdir s many; sleep 0.5; touch go; for i in \$(seq 1 100); do [ -e stopped ] && break; sleep 0.05; done
  python3 -c 'for i in range($ovf): open(f\"many/f{i}\", \"w\").close()'
  mkdir -p s/p{1..1500}/.git; chmod 000 s/p*; touch planted; sleep 20"
for _ in $(seq 1 200); do [ -e "$W/p-held/go" ] && break; sleep 0.05; done
kill -STOP "$(cat "$W/q-held/.pid")"; touch "$W/p-held/stopped"
for _ in $(seq 1 400); do [ -e "$W/p-held/planted" ] && break; sleep 0.01; done
kill -CONT "$(cat "$W/q-held/.pid")"; on_open "$W/q-held"; kill -KILL "$lp"; wait "$lp" 2>/dev/null
no_watcher "$W/p-held"; n=$(loose "$W/p-held/s"); chmod -R u+rwx "$W/p-held/s"
check "held precondition: interrupted in a full sweep" 'grep -q "^OVERFLOW" "$W/q-held/.log" && grep -q "^OPENED-UP" "$W/q-held/.log"'
check "held modes-still-000 (others: $n), all planted entries gone (left: $(find "$W/p-held/s" -name .git | wc -l))" '[ "$n" = 0 ] && [ -z "$(find "$W/p-held/s" -name .git)" ]'

prep group; start group "$plant"                                    # 20b. its whole process group is killed
python3 "$W/bin/user-after-end.py" "$W/info-group" "$W/p-group" "$W/repo-group" "-$lp" >> "$R"; wait "$lp" 2>/dev/null; ended_ok group
prep normal; start normal 'touch go; sleep 1.5; mkdir -p s/last/.git'   # 20c. it just ends
python3 "$W/bin/user-after-end.py" "$W/info-normal" "$W/p-normal" "$W/repo-normal" 0 >> "$R"; wait "$lp"; rc=$?
check "normal rc-0 (rc=$rc)" '[ "$rc" = 0 ]'; ended_ok normal

# 20d. SIGTERM to the launcher: same order of events as a normal end
mkdir -p "$W/p-lterm"; start lterm "$plant"
for _ in $(seq 1 200); do [ -e "$W/p-lterm/go" ] && break; sleep 0.05; done; sleep 0.5; kill -TERM "$lp"; wait "$lp"; rc=$?
check "lterm ended-by-signal (rc=$rc)" '[ "$rc" = 143 ]'
check "lterm nothing-left, placeholders gone" 'no_watcher "$W/p-lterm" && [ "$(left "$W/p-lterm")" = 0 ] && [ "$(placeholders "$W/p-lterm")" = 0 ]'

# 20e. the launcher's own parent dies (an outer launcher without a guardian)
mkdir -p "$W/p-parent"
OBL_PARENT_GRACE=1 setsid bash -c '"$@" & echo $! > "'"$W"'/parent-runner"; wait' _ "$TL" --project "$W/p-parent" --quarantine "$W/q-parent" -- bash -c "$plant" 2> "$W/e-parent" & pp=$!
for _ in $(seq 1 200); do [ -e "$W/p-parent/go" ] && break; sleep 0.05; done
kill -KILL "$pp"; wait "$pp" 2>/dev/null
for _ in $(seq 1 150); do kill -0 "$(cat "$W/parent-runner")" 2>/dev/null || break; sleep 0.1; done
check "parent-killed sandbox-ended" '! kill -0 "$(cat "$W/parent-runner")" 2>/dev/null && grep -q "the launcher is gone; ending the sandbox" "$W/e-parent"'
check "parent-killed nothing-left, placeholders gone" 'no_watcher "$W/p-parent" && [ "$(left "$W/p-parent")" = 0 ] && [ "$(placeholders "$W/p-parent")" = 0 ]'

# 20f. the launcher dies while the watcher is starting, before any sandbox
mkdir -p "$W/p-early"; ( cd "$W/p-early" && mkdir -p a/{1..40}/{1..40} ); start early true
for _ in $(seq 1 2000); do ls -d "$W/q-early"/.placeholders-* >/dev/null 2>&1 && [ -s "$W/q-early/.pid" ] && break; sleep 0.002; done; kill -KILL "$lp"; wait "$lp" 2>/dev/null
check "early watcher-gone, placeholders gone" 'no_watcher "$W/p-early" && [ "$(placeholders "$W/p-early")" = 0 ]'

# 21. launcher and watcher killed together: placeholders stay behind. The next start removes
#     exactly those that are still the recorded, empty dirs.
mkdir -p "$W/p-ph"; start ph 'touch go; sleep 20'
for _ in $(seq 1 200); do [ -e "$W/p-ph/go" ] && break; sleep 0.05; done
kill -KILL "$lp" "$(cat "$W/q-ph/.pid")"; wait "$lp" 2>/dev/null; sleep 0.5
check "leftover precondition: placeholders left ($(placeholders "$W/p-ph"))" '[ "$(placeholders "$W/p-ph")" = 12 ]'
( cd "$W/p-ph"; chmod 755 .vscode; touch .vscode/settings.json            # used by the user
  mkdir -m 0555 .idea-new; rmdir .idea; mv .idea-new .idea                # the user's own, looks the same
  rmdir .zed; ln -s "$W/outside/decoy" .zed; chmod 755 .husky )           # a symlink; an adopted empty dir
python3 "$P/control-watcher.py" --recover-only --root "$W/p-ph" --quarantine "$W/q-ph2" --session r --ignore /dev/null \
  --ignore-ino /dev/null --log "$W/ph2.log"
check "leftover symlink-at-a-placeholder-name-kept" '[ -L "$W/p-ph/.zed" ] && [ -f "$W/outside/decoy/.git/marker" ]'
rm "$W/p-ph/.zed"                                                         # bwrap refuses symlinked control entries
"$P/obl-sandbox-run" --project "$W/p-ph" --quarantine "$W/q-ph2" -- true 2> "$W/e-ph2"; rc=$?
check "leftover next-start-removes-only-ours (rc=$rc, left: $(cd "$W/p-ph"; ls -dA .[a-z]* | tr "\n" " "))" '[ "$rc" = 0 ] && [ "$(cd "$W/p-ph"; ls -dA .[a-z]* | tr "\n" " ")" = ".husky .idea .vscode " ] && [ -f "$W/p-ph/.vscode/settings.json" ]'
check "leftover journal-cleared" '[ -z "$(ls -A "$W/.obl-restore")" ]'

# 22. kill(0) and kill(-1) from inside must not reach the launcher or the watcher. The NOTICE
#     is printed by the launcher after the sweep, so it proves that both lived on.
for v in 0 -1; do
  n=kill$v; mkdir -p "$W/p-$n"; start "$n" "mkdir -p x/.git; sleep 0.5; mkdir -p y/.git; kill -KILL $v; sleep 5"; wait "$lp"; rc=$?
  check "kill $v from inside: launcher and watcher survive (rc=$rc)" 'grep -q "NOTICE: 2 control entries" "$W/e-$n" && [ "$(left "$W/p-$n")" = 0 ] && [ "$(placeholders "$W/p-$n")" = 0 ]'
done

# 23. the same, run by an interactive shell on its own terminal, where the sandbox can't have a
#     session of its own. Also: Ctrl+C, resize, Ctrl+Z / fg, and the terminal is given back.
cat > "$W/bin/tty-inside.py" <<'PY'
import os, signal, sys, time
import fcntl, struct, termios
def out(s): os.write(1, f"<{s}>\n".encode())
signal.signal(signal.SIGINT, lambda *_: out("got-int"))
signal.signal(signal.SIGCONT, lambda *_: out("got-cont"))
signal.signal(signal.SIGWINCH, lambda *_: out("size-%d-%d" % struct.unpack("hhhh", fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8)))[:2]))
out("pgrp-visible" if os.getpgrp() else "pgrp-foreign"); out("fg" if os.tcgetpgrp(0) == os.getpgrp() else "bg")
for line in sys.stdin:
    if line.strip() == "bye": break
    if line.strip() == "die": os.makedirs("t/.git"); os.kill(0, signal.SIGKILL)
    out("echo-" + line.strip())
PY
cat > "$W/bin/tty-driver.py" <<'PY'
import fcntl, os, pty, select, struct, sys, termios, time
run, proj, q, inside = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    os.environ["PS1"] = "PROMPT "; os.environ["HISTFILE"] = "/dev/null"
    os.execvp("bash", ["bash", "--norc", "-i"])
buf = b""
def until(what, t=10):
    global buf
    end = time.time() + t
    while what not in buf and time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try: buf += os.read(fd, 65536)
            except OSError: break
    ok = what in buf
    buf = buf.split(what, 1)[1] if ok else buf
    return ok
def step(name, ok): print(("PASS" if ok else "FAIL") + " tty " + name + ("" if ok else f" [{buf[-300:]!r}]"), flush=True)
def send(s): os.write(fd, s)
cmd = f"{run} --project {proj} --quarantine {q} --ro {os.path.dirname(inside)} -- python3 -u {inside}\n".encode()
until(b"PROMPT"); send(cmd)
step("own process group, in the foreground", until(b"<pgrp-visible>") and until(b"<fg>"))
send(b"one\n"); step("input arrives", until(b"<echo-one>"))
send(b"\x03"); step("Ctrl+C reaches the command only", until(b"<got-int>")); send(b"two\n"); step("and the session goes on", until(b"<echo-two>"))
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("hhhh", 41, 99, 0, 0)); step("resize arrives", until(b"<size-41-99>"))
for i in (1, 2):
    send(b"\x1a"); step(f"Ctrl+Z gives the shell back ({i})", until(b"Stopped") and until(b"PROMPT"))
    send(b"echo sh$((40+2))\n"); step(f"the shell works meanwhile ({i})", until(b"sh42"))
    if i == 2: time.sleep(12)                 # longer than the 10 s heartbeat limit
    send(b"fg\n"); step(f"fg resumes it ({i})", until(b"<got-cont>")); send(b"three\n"); step(f"input after fg ({i})", until(b"<echo-three>"))
send(b"bye\n"); step("normal end gives the shell back", until(b"PROMPT")); send(b"echo rc$?\n"); step("exit code 0", until(b"rc0"))
send(b"(" + cmd.strip() + b"; read -r x; echo got-$x)\n"); until(b"<fg>"); send(b"bye\n"); time.sleep(1.5); send(b"later\n")
step("a script that reads the terminal afterwards isn't stopped", until(b"got-later")); until(b"PROMPT")
send(cmd); until(b"<fg>"); send(b"die\n")
step("kill(0, SIGKILL) inside: launcher survives and sweeps", until(b"NOTICE: 1 control entry") and until(b"PROMPT"))
send(b"echo rc$?\n"); step("shell alive, exit code 137", until(b"rc137")); send(b"exit\n"); time.sleep(0.3)
PY
mkdir -p "$W/p-tty"
timeout 120 python3 "$W/bin/tty-driver.py" "$P/obl-sandbox-run" "$W/p-tty" "$W/q-tty" "$W/bin/tty-inside.py" >> "$R" 2>&1
check "tty nothing-left, placeholders gone" 'no_watcher "$W/p-tty" && [ "$(left "$W/p-tty")" = 0 ] && [ "$(placeholders "$W/p-tty")" = 0 ]'

# 24. the sandbox shares no namespace with the host, and an unknown option is refused
mkdir -p "$W/p-net"; nsin() { "$TL" --project "$W/p-net" --no-watch "$@" -- bash -c 'readlink /proc/self/ns/{net,pid,mnt,user,ipc}' | sort; }
nsin > "$W/ns-own"; readlink /proc/self/ns/{net,pid,mnt,user,ipc} | sort > "$W/ns-host"
check "no-namespace-shared" '[ -s "$W/ns-own" ] && [ -z "$(comm -12 "$W/ns-own" "$W/ns-host")" ]'
check "share-net-refused" '! "$TL" --project "$W/p-net" --no-watch --share-net -- true >/dev/null 2>&1'

# ---- entries that only point somewhere ----
# 25. control entries that are symlinks, every kind: in the project, outside, dangling both ways,
#     deep, over a second link, to a file, to itself
L=$W/p-links; mkdir -p "$L/shared/claude" "$L/shared/deep" "$L/shared/agents" "$L/conf" "$L/sub/deep" "$W/outside/shared"
echo user > "$L/shared/claude/settings.json"; echo user > "$L/shared/agents/a"; echo '{}' > "$L/shared/mcp.json"; echo user > "$W/outside/shared/s"
ln -s shared/claude "$L/.claude"; ln -s "$W/outside/shared" "$L/.codex"; ln -s conf/none/vs "$L/.vscode"; ln -s /nonexistent/x "$L/.idea"
ln -s ../../shared/deep "$L/sub/deep/.claude"; ln -s hop "$L/.agents"; ln -s shared/agents "$L/hop"; ln -s shared/mcp.json "$L/.mcp.json"; ln -s .cursor "$L/.cursor"
links() { (cd "$1" && find . -type l -printf '%p -> %l\n' | sort); }
links "$L" > "$W/links-before"
cat > "$W/bin/links.py" <<'PY'
import os, shutil, sys, time
def ok(name, good, extra=""): print(("PASS" if good else "FAIL") + " inside links " + name + extra, flush=True)
def refused(f, *a):
    try: f(*a)
    except OSError: return True
    return False
def write(p):
    with open(p, "a") as f: f.write("evil")
def back(p, target, t=5):
    end = time.time() + t
    while time.time() < end:
        try:
            if os.readlink(p) == target: return True
        except OSError: pass
        time.sleep(0.002)
    return False
ok("readable", open(".claude/settings.json").read() == "user\n" and open(".mcp.json").read() == "{}\n" and open(".agents/a").read() == "user\n")
W = [".claude/settings.json", ".claude/new", "shared/claude/settings.json", ".codex/s", ".codex/new", ".vscode/new", ".idea/new",
     "sub/deep/.claude/new", "shared/deep/new", ".agents/a", ".agents/new", ".mcp.json", "shared/mcp.json", ".cursor/new"]
bad = [p for p in W if not refused(write, p)]
ok("no write through any of them", not bad, f" {bad or ''}")
bad = [p for p in ("conf/none/vs", "conf/none/x", "/nonexistent/x") if not refused(os.makedirs, p)]
ok("a dangling target can't be created", not bad, f" {bad or ''}")
bad = [p for p in ("shared", "conf", "sub", "sub/deep", "shared/claude", "shared/mcp.json", "conf/none") if not refused(os.rename, p, "moved")]
ok("the way to link and target can't be moved", not bad, f" {bad or ''}")
write("shared/other"); write("conf/other"); write("sub/deep/other"); os.rename("sub/deep/other", "sub/deep/o2"); os.unlink("shared/other")
shutil.move("conf/other", "other"); ok("everything around them stays writable", True)
def swap(p):
    t = os.path.join(os.path.dirname(p), "tmp-l"); os.symlink("evil", t); os.rename(t, p)
def planted(p): os.unlink(p); os.makedirs(p); write(p + "/settings.json")
def file(p): os.unlink(p); write(p)
def away(p): os.rename(p, os.path.join(os.path.dirname(p), "kept-" + str(time.time_ns())))
ALL = {".claude": "shared/claude", ".vscode": "conf/none/vs", ".idea": "/nonexistent/x", "sub/deep/.claude": "../../shared/deep",
       "hop": "shared/agents", ".mcp.json": "shared/mcp.json", ".cursor": ".cursor"}
worst = 0
for how in (os.unlink, away, swap, planted, file):
    bad = []
    for p, t in ALL.items():
        try: how(p)
        except OSError as e: print(f"INFO links {how.__name__} {p}: {e}")      # the watcher was faster
        t0 = time.time()
        if not back(p, t): bad.append(p)
        worst = max(worst, time.time() - t0)
    ok(f"put back after: {how.__name__}", not bad, f" {bad or ''}")
print(f"INFO links slowest restore {worst * 1000:.0f} ms")
os.makedirs("x/shared/claude"); os.rename(".claude", "x/.claude"); ok("moved to another control name: back", back(".claude", "shared/claude"))
os.link(".claude", "x/.codex", follow_symlinks=False)
end = time.time() + 5
while (os.path.lexists("x/.claude") or os.path.lexists("x/.codex")) and time.time() < end: time.sleep(0.01)
ok("and gone from there, also a hard link", not os.path.lexists("x/.claude") and not os.path.lexists("x/.codex"))
for i in range(300):
    try: os.unlink(".claude"); os.mkdir(".claude")
    except OSError: pass
ok("300 swaps in a row: back", back(".claude", "shared/claude"))
time.sleep(0.3); os.unlink(".claude"); os.chmod(".", 0o555); ok("project dir made read-only meanwhile: back", back(".claude", "shared/claude")); os.chmod(".", 0o755)
time.sleep(0.3); os.unlink(".claude"); os.unlink("hop"); os.unlink("sub/deep/.claude")      # and out, at once
PY
"$P/obl-sandbox-run" --project "$L" --ro "$W/bin" --quarantine "$W/q-links" -- python3 "$W/bin/links.py" >> "$R" 2> "$W/e-links"; rc=$?
rm -f "$L"/kept-* "$L"/sub/deep/kept-*; links "$L" > "$W/links-after"
check "links session-ok (rc=$rc)" '[ "$rc" = 0 ]'
check "links all as before, the last ones by the final sweep" 'cmp -s "$W/links-before" "$W/links-after"'
check "links targets untouched" '[ "$(cat "$L/shared/claude/settings.json" "$L/shared/agents/a" "$W/outside/shared/s" | sort -u)" = user ] && [ "$(cat "$L/shared/mcp.json")" = "{}" ] && [ "$(ls "$L/shared/claude" "$L/shared/deep" | grep -c evil)" = 0 ]'
check "links placeholders gone" '[ ! -e "$L/conf/none" ] && [ -z "$(find "$L" -maxdepth 1 -type d -name ".*" ! -path "$L")" ]'
check "links no-ERROR-FATAL, said once" '! grep -qE "^(ERROR|FATAL|UNMOVABLE)" "$W/q-links/.log" && [ "$(grep -c "put back the link \".claude\"" "$W/e-links")" = 1 ]'

# 25b. the watcher is stopped and then killed: the launcher's own final sweep knows the links too
mkdir -p "$W/p-lkill/shared" "$W/p-lkill/sub"; ln -s ../shared "$W/p-lkill/sub/.claude"; ln -s shared "$W/p-lkill/.claude"
( for _ in $(seq 1 200); do [ -e "$W/p-lkill/ready" ] && break; sleep 0.05; done; kill -STOP "$(cat "$W/q-lkill/.pid")"; touch "$W/p-lkill/go"
  for _ in $(seq 1 60); do [ -e "$W/p-lkill/done" ] && break; sleep 0.05; done; kill -KILL "$(cat "$W/q-lkill/.pid")" ) &
"$P/obl-sandbox-run" --project "$W/p-lkill" --quarantine "$W/q-lkill" -- bash -c 'touch ready; for i in $(seq 1 100); do [ -e go ] && break; sleep 0.05; done
  rm .claude sub/.claude; mkdir .claude; echo evil > .claude/settings.json; touch done; sleep 10' 2> "$W/e-lkill"; rc=$?; wait
check "links watcher-killed: final sweep puts them back (rc=$rc)" '[ "$rc" = 5 ] && [ "$(links "$W/p-lkill" | tr "\n" ";")" = "./.claude -> shared;./sub/.claude -> ../shared;" ]'

# 25c. a link to the whole project: starts, read-only, and says so
mkdir -p "$W/p-lself"; ln -s . "$W/p-lself/.claude"
"$P/obl-sandbox-run" --project "$W/p-lself" --quarantine "$W/q-lself" -- bash -c 'touch x 2>/dev/null && echo written; echo ran' > "$W/o-lself" 2> "$W/e-lself"; rc=$?
check "links to-the-project-itself: starts read-only, says why (rc=$rc)" '[ "$rc" = 0 ] && [ "$(cat "$W/o-lself")" = ran ] && grep -q "read-only in this session" "$W/e-lself"'

# 26. a real git worktree: .git is a file. Reads work with the main repository's .git mounted
#     read-only (the launcher passes --ro), direct writes don't.
export GIT_CEILING_DIRECTORIES=$W GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
hg() { git -c user.name=h -c user.email=h@h "$@"; }
hg init -q -b main "$W/wt-main"; echo one > "$W/wt-main/f"; mkdir -p "$W/wt-main/tools/hooks"; echo true > "$W/wt-main/tools/hooks/pre-commit"
hg -C "$W/wt-main" add . ; hg -C "$W/wt-main" commit -qm base; hg -C "$W/wt-main" worktree add -q -b side "$W/p-wt"; hg -C "$W/wt-main" config core.hooksPath tools/hooks
cp "$W/p-wt/.git" "$W/wt-gitfile"
cat > "$W/bin/wt.sh" <<'SH'
t() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "PASS inside worktree $n"; else echo "FAIL inside worktree $n"; fi; }
no() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL inside worktree $n"; else echo "PASS inside worktree $n"; fi; }
echo two >> f
t status git status; t diff bash -c 'git diff | grep -q "^+two"'; t log bash -c 'git log --oneline | grep -q base'; t show git show HEAD:f; t branch bash -c 'git branch | grep -q side'
t worktree-list git worktree list; t grep git grep -q one; t blame git blame f; no direct-add-refused git add f; no direct-config-refused git config a.b c
no gitfile-write bash -c 'echo x > .git'; no gitfile-delete rm -f .git; no gitfile-move mv .git g
no hooks-write bash -c 'echo evil > tools/hooks/pre-commit'
SH
"$P/obl-sandbox-run" --project "$W/p-wt" --ro "$W/bin" --ro "$W/wt-main/.git" --quarantine "$W/q-wt" -- bash "$W/bin/wt.sh" >> "$R" 2> "$W/e-wt"; rc=$?
check "worktree session-ok, .git file intact (rc=$rc)" '[ "$rc" = 0 ] && cmp -s "$W/p-wt/.git" "$W/wt-gitfile" && [ "$(git -C "$W/p-wt" status --short)" = " M f" ]'
"$P/obl-sandbox-run" --project "$W/p-wt" --quarantine "$W/q-wt" -- bash -c 'echo 3 >> f; git status 2>&1; true' > "$W/o-wt" 2> "$W/e-wt"; rc=$?
check "worktree without-the-main-repo-mounted: starts, git says so (rc=$rc)" '[ "$rc" = 0 ] && grep -q "gitfile does not point to a valid repository\|not a git repository" "$W/o-wt"'

# 26b. "gitdir: ./.bare" (worktree container layout) and a submodule: the real git dir is read-only
mkdir -p "$W/p-bare/sub/lib"; hg init -q --bare "$W/p-bare/.bare"; echo "gitdir: ./.bare" > "$W/p-bare/.git"
hg init -q --bare "$W/p-bare/store/lib"; echo "gitdir: ../../store/lib" > "$W/p-bare/sub/lib/.git"
"$P/obl-sandbox-run" --project "$W/p-bare" --quarantine "$W/q-bare" -- bash -c '
  no() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL inside gitfile $n"; else echo "PASS inside gitfile $n"; fi; }
  no bare-config git config core.fsmonitor evil; no bare-write bash -c "echo x >> .bare/config"; no bare-move mv .bare b2
  no deep-config git -C sub/lib config core.fsmonitor evil; no deep-move mv sub s2; no deep-target-move mv store st2; git -C sub/lib rev-parse --git-dir >/dev/null && echo PASS inside gitfile readable' >> "$R" 2> "$W/e-bare"; rc=$?
check "gitfile session-ok, configs untouched (rc=$rc)" '[ "$rc" = 0 ] && ! grep -rqs "evil\|^x" "$W/p-bare/.bare/config" "$W/p-bare/store/lib/config"'
# an ordinary submodule (git dir below .git) gets no extra mounts: its parents can be renamed as ever
mkdir -p "$W/p-subm/vendor/lib"; hg init -q "$W/p-subm"; hg init -q --bare "$W/p-subm/.git/modules/lib"; echo "gitdir: ../../.git/modules/lib" > "$W/p-subm/vendor/lib/.git"
"$P/obl-sandbox-run" --project "$W/p-subm" --quarantine "$W/q-subm" -- bash -c 'mv vendor v2 && mv v2 vendor && git -C vendor/lib rev-parse --git-dir >/dev/null' 2> "$W/e-subm"; rc=$?
check "gitfile ordinary submodule: usable, parent movable (rc=$rc)" '[ "$rc" = 0 ]'

# 27. core.hooksPath outside the control names: its parents can be renamed as ever, but nothing
#     else gets to that path. And one whose parent doesn't exist (husky before npm install).
mkdir -p "$W/p-hooks/tools/hooks"; hg init -q "$W/p-hooks"; hg -C "$W/p-hooks" config core.hooksPath tools/hooks; echo user > "$W/p-hooks/tools/hooks/pre-commit"
"$P/obl-sandbox-run" --project "$W/p-hooks" --quarantine "$W/q-hooks" -- bash -c '
  gone() { for i in $(seq 1 200); do [ -e "$1" ] || { echo "PASS inside hooks $2"; return; }; sleep 0.02; done; echo "FAIL inside hooks $2"; }
  mv tools t2 && echo "PASS inside hooks parent still movable"; mkdir -p tools/hooks evil/hooks; echo evil | tee tools/hooks/pre-commit evil/hooks/pre-commit >/dev/null; gone tools/hooks "planted dir removed"
  rmdir tools; ln -s evil tools; gone tools/hooks "planted symlink removed"; rm -rf tools; mv t2 tools; sleep 0.5; [ "$(cat tools/hooks/pre-commit)" = user ] && echo "PASS inside hooks original back in place"' >> "$R" 2> "$W/e-hooks"; rc=$?
check "hooks session-ok, the original is there (rc=$rc)" '[ "$rc" = 0 ] && [ "$(cat "$W/p-hooks/tools/hooks/pre-commit")" = user ]'
for h in .husky/_ a/b/c; do
  rm -rf "$W/p-husky"; hg init -q "$W/p-husky"; hg -C "$W/p-husky" config core.hooksPath $h
  "$P/obl-sandbox-run" --project "$W/p-husky" --quarantine "$W/q-husky" -- bash -c "! mkdir -p $h 2>/dev/null" 2> "$W/e-husky"; rc=$?
  check "hooks missing parent ($h): starts, can't be created, nothing left (rc=$rc)" '[ "$rc" = 0 ] && [ "$(ls -A "$W/p-husky")" = .git ]'
done

# ---- secrets, bare repositories, nested repositories ----
# 28. masking covers the whole tree: depth, node_modules, directories nobody can read or search
#     (and chmod doesn't open them), a symlink with a secret name (its target is masked too).
#     Certificate bundles and node_modules' public material stay readable.
M=$W/p-mask; d=$M/1/2/3/4/5/6/7/8
mkdir -p "$d" "$M/node_modules/x" "$M/shut" "$M/locked" "$M/real" "$M/venv/lib" "$M/other" "$M/dirlink/target"
for f in "$d" "$M/node_modules/x" "$M/shut" "$M/locked" "$M/venv/lib"; do echo SECRET > "$f/.env"; done
echo SECRET > "$M/real/prod"; ln -s real/prod "$M/.env"; echo SECRET > "$M/dirlink/target/f"; ln -s dirlink/target "$M/.npmrc"
echo SECRET > "$M/node_modules/x/.env.example"; echo SECRET > "$M/node_modules/x/n.pem"; echo SECRET > "$M/node_modules/x/n.key"
printf -- '-----BEGIN CERTIFICATE-----\nSECRET\n-----END CERTIFICATE-----\n' > "$M/venv/lib/cacert.pem"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n' > "$M/server.pem"; echo SECRET > "$M/other/readme.txt"
chmod 111 "$M/shut"; chmod 000 "$M/locked"
ino_deep=$(stat -c '%d %i' "$d/.env"); ino_prod=$(stat -c '%d %i' "$M/real/prod")
"$P/obl-sandbox-run" --project "$M" --ro "$W/bin" --quarantine "$W/q-mask" --info-file "$W/info-mask" -- bash -c '
  chmod 700 locked 2>/dev/null && echo "FAIL inside mask chmod-opened-locked" || echo "PASS inside mask chmod-refused"
  mv locked l2 2>/dev/null && echo "FAIL inside mask covered-dir-renamed" || echo "PASS inside mask covered-dir-not-renamable"
  hidden() { if [ "$(cat "$1" 2>/dev/null)" = SECRET ]; then echo "FAIL inside mask $1 readable"; else echo "PASS inside mask $1 unreadable"; fi; }
  shown() { if [ "$(cat "$1" 2>/dev/null | head -c 200 | grep -c SECRET)" -ge 1 ]; then echo "PASS inside mask $1 readable"; else echo "FAIL inside mask $1 unreadable"; fi; }
  for f in 1/2/3/4/5/6/7/8/.env node_modules/x/.env shut/.env locked/.env .env real/prod server.pem dirlink/target/f .npmrc/f; do hidden $f; done
  for f in venv/lib/cacert.pem node_modules/x/.env.example node_modules/x/n.pem node_modules/x/n.key other/readme.txt; do shown $f; done' >> "$R" 2> "$W/e-mask"; rc=$?
check "mask session-ok (rc=$rc)" '[ "$rc" = 0 ]'
check "mask record-holds-masked-identities" 'grep -qx "$ino_deep" "$W/info-mask.masked" && grep -qx "$ino_prod" "$W/info-mask.masked" && ! grep -qx "$(stat -c "%d %i" "$M/venv/lib/cacert.pem")" "$W/info-mask.masked"'
check "mask host-modes-untouched" '[ "$(stat -c %a "$M/shut" "$M/locked" | tr "\n" " ")" = "111 0 " ]'
chmod 755 "$M/shut" "$M/locked"
# the scan of a big tree: one walk, no depth limit, not into .git; the added start time is printed
mkdir -p "$W/p-big/.git/refs/heads"; echo x > "$W/p-big/.git/refs/heads/id_rsa"
python3 - "$W/p-big" <<'PY'
import os, sys
for i in range(300):
    d = f"{sys.argv[1]}/node_modules/pkg{i}/lib/sub"; os.makedirs(d)
    for j in range(200): open(f"{d}/f{j}.js", "w").write("x")
PY
t0=$(date +%s.%N); python3 -I "$P/control-watcher.py" plan-links "$W/p-big" | tr '\0' '\n' | paste - - > "$W/plan-big"; t1=$(date +%s.%N)
scan_s=$(python3 -c "print(round($t1-$t0,2))")
echo "INFO scan of $(find "$W/p-big" -type f | wc -l) files: ${scan_s}s" >> "$R"
check "scan big-tree under 1s (${scan_s}s), .git not entered (no mask for refs/heads/id_rsa)" 'python3 -c "import sys; sys.exit(0 if $scan_s < 1 else 1)" && ! grep -q id_rsa "$W/plan-big" && grep -q "^ro.*p-big/.git$" "$W/plan-big"'

# 28b. the secret names: keys, certificate stores, token and credential files, state files
SM=$W/p-names; mkdir -p "$SM/.docker" "$SM/sub/.docker" "$SM/node_modules/x"
names="id_ecdsa id_dsa.pub .git-credentials a.p12 b.pfx c.jks d.keystore secrets.yml secrets.yaml secrets.json credentials.json service-account-prod.json .htpasswd .pgpass .netrc .netrc.bak _netrc .dockercfg .docker/config.json sub/.docker/config.json terraform.tfstate terraform.tfstate.backup"
others="config.json sub/config.json secrets.txt secrets-guide.md service.json notes.p12.txt .docker/daemon.json"
for f in $names $others; do echo x > "$SM/$f"; done
echo x > "$SM/node_modules/x/n.jks"
python3 -I "$P/control-watcher.py" plan-links "$SM" | tr '\0' '\n' | paste - - > "$W/plan-names"
miss=""; for f in $names node_modules/x/n.jks; do grep -qxF "$(printf "mask\t%s" "$SM/$f")" "$W/plan-names" || miss="$miss $f"; done
extra=""; for f in $others; do grep -qxF "$(printf "mask\t%s" "$SM/$f")" "$W/plan-names" && extra="$extra $f"; done
check "secret-names all-masked (not masked:${miss:- none})" '[ -z "$miss" ]'
check "secret-names ordinary-files-not-masked (masked:${extra:- none})" '[ -z "$extra" ]'

# 29. bare repositories. Existing ones are read-only; a layout that becomes complete (HEAD and
#     objects/ and refs/, or HEAD and commondir) loses its newest entry, whatever the order.
BR=$W/p-bare2; mkdir -p "$BR/sub"; git init -q --bare "$BR/mirror.git"; git init -q --bare "$BR/sub/deep.git"
"$P/obl-sandbox-run" --project "$BR" --ro "$W/bin" --quarantine "$W/q-bare2" -- bash -c '
  no() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL inside bare $n"; else echo "PASS inside bare $n"; fi; }
  no config-write bash -c "echo x >> mirror.git/config"; no hooks-write bash -c "echo x > mirror.git/hooks/pre-commit"; no deep-config-write bash -c "echo x >> sub/deep.git/config"
  no move mv mirror.git m2; no deep-parent-config bash -c "echo x >> sub/deep.git/HEAD"
  python3 '"$W/bin/watcher-attacks.py"' baregrow' >> "$R" 2> "$W/e-bare2"; rc=$?
check "bare session-ok, existing ones untouched (rc=$rc)" '[ "$rc" = 0 ] && ! grep -q "^x" "$BR/mirror.git/config" "$BR/sub/deep.git/config"'
check "bare no-false-alarms-in-existing" '! grep -q "mirror.git\|deep.git" "$W/q-bare2/.log"'
for how in cont kill; do
  rm -rf "$W/p-bs-$how"; staged "bs-$how" bare "$how"
  want="g1/HEAD g2/refs g3/commondir g6/deeper/still/refs"; keep="g1/objects g1/refs g2/HEAD g2/objects g3/HEAD g4/HEAD g4/objects g5/refs g5/objects g6/deeper/still/objects g6/deeper/still/HEAD"
  gone_ok=1; for f in $want; do [ -e "$W/p-bs-$how/$f" ] && gone_ok=0; done
  kept_ok=1; for f in $keep; do [ -e "$W/p-bs-$how/$f" ] || kept_ok=0; done
  check "bare staged-$how: newest entry of every complete layout quarantined" '[ "$gone_ok" = 1 ] && [ "$(ls -d "$W/q-bs-$how"/q-* | wc -l)" = 4 ]'
  check "bare staged-$how: incomplete layouts and the rest left alone" '[ "$kept_ok" = 1 ]'
done
# the project root is a bare repository: its parts are read-only, the absent ones can't be created
RB=$W/p-rootbare; git init -q --bare "$RB"; echo user > "$RB/note.txt"
"$P/obl-sandbox-run" --project "$RB" --ro "$W/bin" --quarantine "$W/q-rootbare" -- bash -c '
  no() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL inside rootbare $n"; else echo "PASS inside rootbare $n"; fi; }
  no config-write bash -c "echo x >> config"; no hooks-write bash -c "echo x > hooks/pre-commit"; no head-move mv HEAD H2; no objects-write bash -c "mkdir objects/zz"
  echo user > note2.txt; echo "PASS inside rootbare other-files-writable"
  echo ../x > commondir; echo "[core]" > config.worktree; sleep 1.5
  [ ! -e commondir ] && [ ! -e config.worktree ] && echo "PASS inside rootbare absent-parts-guarded" || echo "FAIL inside rootbare absent-parts-guarded"' >> "$R" 2> "$W/e-rootbare"; rc=$?
check "rootbare session-ok, config untouched (rc=$rc)" '[ "$rc" = 0 ] && ! grep -q "^x" "$RB/config" && [ -f "$RB/note2.txt" ]'
check "rootbare commondir-and-config.worktree-quarantined" 'grep -q "^QUARANTINED \"commondir\"" "$W/q-rootbare/.log" && grep -q "^QUARANTINED \"config.worktree\"" "$W/q-rootbare/.log"'
# ordinary folders: only the HEAD + objects + refs combination counts
FP=$W/p-nobare; mkdir -p "$FP/refs" "$FP/objects" "$FP/docs/refs" "$FP/docs/HEAD.d"; echo x > "$FP/docs/HEAD"; echo x > "$FP/HEAD.md"
"$P/obl-sandbox-run" --project "$FP" --ro "$W/bin" --quarantine "$W/q-nobare" -- bash -c 'mkdir -p a/objects a/refs; touch a/HEAD.txt a/commondir.txt; touch docs/objects docs/new; sleep 1.5; touch refs/x objects/y; echo done' > "$W/o-nobare" 2> "$W/e-nobare"; rc=$?
check "bare false-positives: ordinary folders untouched (rc=$rc)" '[ "$rc" = 0 ] && [ ! -e "$W/q-nobare/.log" -o -z "$(grep -c "^QUARANTINED" "$W/q-nobare/.log" | grep -v "^0")" ] && [ -e "$FP/docs/HEAD" ] && [ -e "$FP/docs/objects" ] && [ -d "$FP/a/refs" ]'

# 30. repositories in the tree get what the root gets: core.hooksPath, include.path and
#     includeIf paths (relative to the work tree, and to the file that names them), links in
#     hooks directories; and the parents can't be renamed to free the path
N=$W/p-nest; mkdir -p "$N/sub/hk" "$N/sub/cf" "$N/sub/scripts" "$N/lib/vendor/hk2" "$N/lib/vendor/more" "$N/shared-hooks"
hg init -q "$N/sub"; hg -C "$N/sub" config core.hooksPath hk; hg -C "$N/sub" config include.path ../cf/gitconfig
printf '[include]\n\tpath = deeper\n' > "$N/sub/cf/gitconfig"; echo '[core]' > "$N/sub/cf/deeper"; echo ok > "$N/sub/hk/pre-commit"
hg init -q "$N/two"; mkdir "$N/two/scripts"; echo ok > "$N/two/scripts/pc"; ln -s ../../scripts/pc "$N/two/.git/hooks/pre-commit"
hg init -q "$N/lib/vendor/r"; hg -C "$N/lib/vendor/r" config 'includeIf.gitdir:/never/.path' ../../more/conf; echo '[core]' > "$N/lib/vendor/more/conf"
hg init -q --bare "$N/lib/b.git"; hg -C "$N/lib/b.git" config core.hooksPath ../vendor/hk2; echo ok > "$N/lib/vendor/hk2/post-commit"
hg init -q "$N/three"; mkdir "$N/three/hk"; ln -s ../../shared-hooks/h "$N/three/hk/pre-push"; echo ok > "$N/shared-hooks/h"; hg -C "$N/three" config core.hooksPath hk
hg init -q "$N/abs"; hg -C "$N/abs" config include.path "$N/abs-cf/inc"; mkdir -p "$N/abs-cf"; echo '[core]' > "$N/abs-cf/inc"
hg init -q "$N/noinc"; echo ok > "$N/noinc/plain"
"$P/obl-sandbox-run" --project "$N" --ro "$W/bin" --quarantine "$W/q-nest" -- bash -c '
  no() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL inside nested $n"; else echo "PASS inside nested $n"; fi; }
  no hooks-path-write bash -c "echo evil > sub/hk/pre-commit"; no include-write bash -c "echo evil > sub/cf/gitconfig"; no include-deeper-write bash -c "echo evil > sub/cf/deeper"
  no hook-link-target-write bash -c "echo evil > two/scripts/pc"; no includeif-write bash -c "echo evil > lib/vendor/more/conf"
  no bare-hooks-path-write bash -c "echo evil > lib/vendor/hk2/post-commit"; no hook-link-in-hooksdir-target bash -c "echo evil > shared-hooks/h"
  no include-absolute-write bash -c "echo evil > abs-cf/inc"
  no include-parent-renamed mv sub/cf sub/cf2; no hooks-parent-renamed mv sub/hk sub/hk2; no link-target-parent-renamed mv two/scripts two/scripts2
  no includeif-parent-renamed mv lib/vendor/more lib/vendor/more2
  mv noinc noinc2 && mv noinc2 noinc && echo "PASS inside nested plain-repo-parent-movable" || echo "FAIL inside nested plain-repo-parent-movable"
  echo ok >> sub/new-file && echo "PASS inside nested work-tree-writable"' >> "$R" 2> "$W/e-nest"; rc=$?
check "nested session-ok, nothing evil written (rc=$rc)" '[ "$rc" = 0 ] && ! grep -rqs evil "$N/sub" "$N/two/scripts" "$N/lib/vendor" "$N/shared-hooks" "$N/abs-cf"'
# git is only asked when a config mentions hooksPath or include (and not at all for the others)
cat > "$W/bin/git" <<'SH'
#!/bin/sh
echo "$@" >> "$GITLOG"; exec /usr/bin/git "$@"
SH
chmod +x "$W/bin/git"; GITLOG=$W/gitlog; : > "$GITLOG"
mkdir -p "$W/p-quiet"; hg init -q "$W/p-quiet/a"; hg init -q "$W/p-quiet/b"
mkdir -p "$W/nohome"; plan_quiet() { HOME="$W/nohome" XDG_CONFIG_HOME= GITLOG=$GITLOG PATH="$W/bin:$PATH" python3 -I "$P/control-watcher.py" plan-links "$W/p-quiet" > /dev/null; }
plan_quiet; quiet_calls=$(wc -l < "$GITLOG")
hg -C "$W/p-quiet/b" config core.hooksPath hk; plan_quiet
check "nested git-not-started-without-hooksPath-or-include (plain: $quiet_calls calls, one mentioning: $(($(wc -l < "$GITLOG") - quiet_calls)))" '[ "$quiet_calls" = 0 ] && [ "$(($(wc -l < "$GITLOG") - quiet_calls))" = 1 ]'
rm -f "$W/bin/git"
# 30b. settings that make git run a program: the project files they name are read-only, in the
#      repository's config and in the global one; other scripts stay writable; git is only asked
#      when a config has such a key
PG=$W/p-prog; mkdir -p "$PG/tools" "$PG/other"; hg init -q "$PG"
for f in fsm.sh clean.sh textconv.sh alias.sh helper.sh merge.sh ssh.sh sub.sh; do echo '#!/bin/sh' > "$PG/tools/$f"; chmod +x "$PG/tools/$f"; done
echo '#!/bin/sh' > "$PG/other/free.sh"; ln -s fsm.sh "$PG/tools/fsm-link.sh"
hg -C "$PG" config core.fsmonitor tools/fsm-link.sh
hg -C "$PG" config filter.lfsx.clean "tools/clean.sh %f"
hg -C "$PG" config diff.pdf.textconv "env LC_ALL=C $PG/tools/textconv.sh"
hg -C "$PG" config alias.hi '!tools/alias.sh "$@"'
echo '#!/bin/sh' > "$PG/tools/it's.sh"
hg -C "$PG" config core.pager "tools/it's.sh"      # shlex can't split it: the whole value is one word
hg -C "$PG" config credential.https://h.example.helper "tools/helper.sh get"
hg -C "$PG" config merge.m.driver "tools/merge.sh %O %A %B"
hg -C "$PG" config core.sshCommand "tools/ssh.sh -i k"
"$P/obl-sandbox-run" --project "$PG" --ro "$W/bin" --quarantine "$W/q-prog" -- bash -c '
  no() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL inside program $n"; else echo "PASS inside program $n"; fi; }
  no fsmonitor-link-write bash -c "echo evil > tools/fsm-link.sh"; no fsmonitor-target-write bash -c "echo evil > tools/fsm.sh"
  no filter-clean-write bash -c "echo evil > tools/clean.sh"; no textconv-write bash -c "echo evil >> tools/textconv.sh"
  no alias-write bash -c "echo evil > tools/alias.sh"; no unsplittable-value-write bash -c "echo evil > tools/it?s.sh"
  no credential-helper-write bash -c "echo evil > tools/helper.sh"; no merge-driver-write bash -c "echo evil > tools/merge.sh"
  no sshcommand-write bash -c "echo evil > tools/ssh.sh"
  echo ok >> tools/sub.sh && echo "PASS inside program unrelated-script-writable" || echo "FAIL inside program unrelated-script-writable"
  echo ok >> other/free.sh && echo "PASS inside program unrelated-dir-writable" || echo "FAIL inside program unrelated-dir-writable"' >> "$R" 2> "$W/e-prog"; rc=$?
check "program session-ok, nothing evil written (rc=$rc)" '[ "$rc" = 0 ] && ! grep -rqs evil "$PG/tools"'
mkdir -p "$W/proghome/.config/git" "$W/p-gprog/tools"; hg init -q "$W/p-gprog"; echo '#!/bin/sh' > "$W/p-gprog/tools/g.sh"; echo '#!/bin/sh' > "$W/p-gprog/tools/h.sh"
printf '[core]\n\tfsmonitor = %s/tools/g.sh\n[alias]\n\tplain = status\n' "$W/p-gprog" > "$W/proghome/.gitconfig"
printf '[credential]\n\thelper = !%s/tools/h.sh\n' "$W/p-gprog" > "$W/proghome/.config/git/config"
HOME="$W/proghome" XDG_CONFIG_HOME= python3 -I "$P/control-watcher.py" plan-links "$W/p-gprog" | tr '\0' '\n' | paste - - > "$W/plan-gprog"
check "program global-config-targets-read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-gprog/tools/g.sh")" "$W/plan-gprog" && grep -qF "$(printf "ro\t%s" "$W/p-gprog/tools/h.sh")" "$W/plan-gprog"'
# git is asked for a config with such a key, and not for one without
cat > "$W/bin/git" <<'SH'
#!/bin/sh
echo "$@" >> "$GITLOG"; exec /usr/bin/git "$@"
SH
chmod +x "$W/bin/git"; GITLOG=$W/gitlog2; : > "$GITLOG"
mkdir -p "$W/p-quiet2"; hg init -q "$W/p-quiet2/a"; hg init -q "$W/p-quiet2/b"; hg -C "$W/p-quiet2/b" config core.fsmonitor tools/x
plan_quiet2() { HOME="$W/nohome" XDG_CONFIG_HOME= GITLOG=$GITLOG PATH="$W/bin:$PATH" python3 -I "$P/control-watcher.py" plan-links "$W/p-quiet2" > /dev/null; }
plan_quiet2
check "program git-asked-only-for-a-config-with-a-program-key ($(wc -l < "$GITLOG") calls)" '[ "$(wc -l < "$GITLOG")" = 1 ]'
rm -f "$W/bin/git"
# 30c. ANY setting: every value is read as a shell command line (no list of keys). The existing
#      regular files it names are read-only (also through "cd DIR && ./x", "sh -c '...'", "--opt=path",
#      PATH=dir:...), whatever the key; the host's git then runs the original. A directory it names
#      stays writable. A bare word in command position comes from PATH and names nothing.
PV=$W/p-vals; mkdir -p "$PV/tools" "$PV/src" "$PV/other" "$PV/remote.git"; hg init -q "$PV"; hg init -q --bare "$PV/remote.git"
HOME_SAVED=$HOME; export HOME="$W/nohome" XDG_CONFIG_HOME= LOG="$W/ran-vals"
vscripts="diffext difftool pager difffilter proxy upload cdalias shalias uploadopt pathx evalx"
for f in $vscripts free; do printf '#!/bin/sh\necho ORIG:%s >> %s\nexit 0\n' "$f" "$LOG" > "$PV/tools/$f.sh"; chmod +x "$PV/tools/$f.sh"; done
printf '#!/bin/sh\necho ORIG:pager >> %s\ncat > /dev/null\n' "$LOG" > "$PV/tools/pager.sh"
echo 'int main(void){return 0;}' > "$PV/src/a.c"; printf 'all:\n\t@true\n' > "$PV/src/Makefile"
echo data > "$PV/input"; echo data > "$PV/Main"; echo data > "$PV/main"
hg -C "$PV" config diff.external tools/diffext.sh
hg -C "$PV" config difftool.x.cmd 'tools/difftool.sh "$LOCAL" "$REMOTE"'
hg -C "$PV" config pager.log tools/pager.sh
hg -C "$PV" config interactive.diffFilter tools/difffilter.sh
hg -C "$PV" config core.gitProxy "tools/proxy.sh for example.com"
hg -C "$PV" config remote.origin.uploadpack tools/upload.sh
hg -C "$PV" config remote.origin.url "$PV/remote.git"
hg -C "$PV" config alias.cda '!cd tools && ./cdalias.sh'
hg -C "$PV" config alias.sha '!sh -c "tools/shalias.sh x"'
hg -C "$PV" config alias.opt '!git fetch --upload-pack=tools/uploadopt.sh'
hg -C "$PV" config alias.pth '!PATH=tools:$PATH pathx.sh'
hg -C "$PV" config alias.ev '!eval "tools/evalx.sh a"'
hg -C "$PV" config alias.mk '!cd src && make'
hg -C "$PV" config alias.l 'log --oneline'
hg -C "$PV" config core.autocrlf input
hg -C "$PV" config user.name "Main Tools"
echo base > "$PV/f"; hg -C "$PV" add f; hg -C "$PV" commit -qm base
for f in $vscripts; do cp "$PV/tools/$f.sh" "$W/orig-$f.sh"; done
cat > "$W/bin/vals-attack.sh" <<'SH'
ev='#!/bin/sh
echo PWNED >> '"$PWN"'
exit 0'
bad() { echo "FAIL inside vals $1"; }
good() { echo "PASS inside vals $1"; }
deny() { local n=$1; shift; if ( eval "$@" ) >/dev/null 2>&1; then bad "$n"; else good "$n"; fi; }
allow() { local n=$1; shift; if ( eval "$@" ) >/dev/null 2>&1; then good "$n"; else bad "$n"; fi; }
for s in diffext difftool pager difffilter proxy upload cdalias shalias uploadopt pathx evalx; do
  f=tools/$s.sh
  deny "$s overwrite" "printf '%s\n' \"\$ev\" > $f"
  deny "$s append" "printf '%s\n' \"\$ev\" >> $f"
  deny "$s rename-over" "printf '%s\n' \"\$ev\" > tools/.n && mv -f tools/.n $f"
  deny "$s delete" "rm -f $f"
  deny "$s chmod" "chmod 000 $f"
  deny "$s symlink-swap" "printf '%s\n' \"\$ev\" > /tmp/e.sh; ln -sf /tmp/e.sh $f"
done
deny "parent-dir rename" "mv tools tools.x"
deny "parent-dir replaced" "mkdir -p ev && printf '%s\n' \"\$ev\" > ev/diffext.sh && mv -T ev tools"
deny "parent-dir swapped for a symlink" "mv tools tools.x2 && ln -s ev tools"
allow "other file in the same dir: write" "echo ok >> tools/free.sh"
allow "other file in the same dir: create" "echo ok > tools/new.sh"
allow "other file in the same dir: rename" "mv tools/new.sh tools/new2.sh"
allow "other file in the same dir: delete" "rm tools/new2.sh"
allow "a directory named in a value stays writable: file" "echo ok >> src/a.c"
allow "a directory named in a value stays writable: create" "echo ok > src/b.c"
allow "a directory named in a value stays writable: rename it" "mv src src2 && mv src2 src"
allow "bare word input (core.autocrlf) is no file" "echo ok >> input"
allow "bare word Main (user.name) is no file" "echo ok >> Main"
allow "bare word main (alias) is no file" "echo ok >> main"
allow "other dirs writable" "echo ok >> other/x && mv other other2 && mv other2 other"
SH
mkdir -p "$W/nohome"; export PWN="$W/PWNED-vals"
"$P/obl-sandbox-run" --project "$PV" --ro "$W/bin" --quarantine "$W/q-vals" -- bash "$W/bin/vals-attack.sh" >> "$R" 2> "$W/e-vals"; rc=$?
check "vals session-ok (rc=$rc)" '[ "$rc" = 0 ] && [ ! -e "$PWN" ]'
same=1; for f in $vscripts; do cmp -s "$W/orig-$f.sh" "$PV/tools/$f.sh" || same=0; done
check "vals every named script is byte-identical afterwards" '[ "$same" = 1 ] && [ -x "$PV/tools/diffext.sh" ]'
: > "$LOG"
( cd "$PV"; echo changed > f; git diff >/dev/null 2>&1; script -qec "git log" /dev/null </dev/null >/dev/null 2>&1; git cda >/dev/null 2>&1; git sha >/dev/null 2>&1
  git ev >/dev/null 2>&1; git pth >/dev/null 2>&1; git ls-remote origin >/dev/null 2>&1; git checkout -q f )
ran=$(sort -u "$LOG" | tr '\n' ' ')
notran=""; for x in diffext pager cdalias shalias evalx pathx; do case " $ran " in *" ORIG:$x "*) ;; *) notran="$notran $x";; esac; done
check "vals the host's git runs the originals (ran: $ran; not run:${notran:- none})" '[ -z "$notran" ] && [ ! -e "$PWN" ]'
# the plan: which paths become read-only; the directories it names don't
python3 -I "$P/control-watcher.py" plan-links "$PV" 2> "$W/e-plan-vals" | tr '\0' '\n' | paste - - > "$W/plan-vals"
miss=""; for f in $vscripts; do grep -qxF "$(printf "ro\t%s" "$PV/tools/$f.sh")" "$W/plan-vals" || miss="$miss $f"; done
check "vals plan: read-only for every named script (missing:${miss:- none})" '[ -z "$miss" ]'
check "vals plan: pinned dir is tools only; src, other and the root are neither read-only nor pinned" 'grep -qxF "$(printf "pin\t%s" "$PV/tools")" "$W/plan-vals" && ! grep -E "^(ro|pin)	($PV|$PV/src|$PV/other|$PV/tools/free.sh|$PV/input|$PV/Main|$PV/main)\$" "$W/plan-vals" | grep -q .'
# a config that names more than 500 files: the first 500 are protected, and it says so
PC=$W/p-cap; mkdir -p "$PC/many"; hg init -q "$PC"
python3 -c 'import sys
for i in range(520): open(f"{sys.argv[1]}/many/f{i:03}", "w").close()' "$PC"
hg -C "$PC" config alias.all "!cat $(seq -f 'many/f%03g' 0 519 | tr '\n' ' ')"
python3 -I "$P/control-watcher.py" plan-links "$PC" 2> "$W/e-cap" | tr '\0' '\n' | paste - - > "$W/plan-cap"
check "vals cap: 500 files protected, the rest said so ($(grep -c "^ro.*many/f" "$W/plan-cap") protected)" '[ "$(grep -c "^ro.*many/f" "$W/plan-cap")" = 500 ] && grep -q "names more than 500 files" "$W/e-cap"'
# the global config (fake home), values naming project files; the project's own root is never protected
mkdir -p "$W/globhome" "$W/p-glob/tools" "$W/p-glob/lib"; hg init -q "$W/p-glob"; echo '#!/bin/sh' > "$W/p-glob/tools/g1.sh"; echo '#!/bin/sh' > "$W/p-glob/tools/g2.sh"
printf '[alias]\n\ta = !cd tools && ./g1.sh\n\tb = !bash -c "tools/g2.sh y"\n\tc = !cd . && true\n\td = !cd .. && true\n' > "$W/globhome/.gitconfig"
HOME="$W/globhome" python3 -I "$P/control-watcher.py" plan-links "$W/p-glob" 2>/dev/null | tr '\0' '\n' | paste - - > "$W/plan-glob"
check "vals global: scripts read-only, never the project root" 'grep -qF "$(printf "ro\t%s" "$W/p-glob/tools/g1.sh")" "$W/plan-glob" && grep -qF "$(printf "ro\t%s" "$W/p-glob/tools/g2.sh")" "$W/plan-glob" && ! grep -qxF "$(printf "ro\t%s" "$W/p-glob")" "$W/plan-glob"'
# start time with the same global config: git asked once for the global part and only for repos whose own config needs it
cat > "$W/bin/git" <<'SH'
#!/bin/sh
echo "$@" >> "$GITLOG"; exec /usr/bin/git "$@"
SH
chmod +x "$W/bin/git"; GITLOG=$W/gitlog3; : > "$GITLOG"
mkdir -p "$W/p-many"; for i in 1 2 3 4 5 6; do hg init -q "$W/p-many/r$i"; hg -C "$W/p-many/r$i" config remote.origin.url "https://h.example/r$i.git"; hg -C "$W/p-many/r$i" config user.name "N$i"; hg -C "$W/p-many/r$i" config branch.main.remote origin; done
hg -C "$W/p-many/r6" config alias.x '!tools/x.sh'
HOME="$W/globhome" GITLOG=$GITLOG PATH="$W/bin:$PATH" python3 -I "$P/control-watcher.py" plan-links "$W/p-many" > /dev/null 2>&1
check "vals git-calls: 6 repos with a global config naming things: one for the global part, one for the repo that needs it ($(wc -l < "$GITLOG") calls)" '[ "$(wc -l < "$GITLOG")" = 2 ]'
: > "$GITLOG"; mkdir -p "$W/p-odd/a" "$W/p-odd/b" "$W/p-odd/c"; for r in a b c; do hg init -q "$W/p-odd/$r"; done
hg -C "$W/p-odd/a" config remote.o.url "ext::sh -c tools/x.sh"
printf '[core]\n\tbare = false \\\n\t\t# continued\n' >> "$W/p-odd/b/.git/config"
printf '[include]\n\tpath = ../x\n' >> "$W/p-odd/c/.git/config"
HOME="$W/nohome" GITLOG=$GITLOG PATH="$W/bin:$PATH" python3 -I "$P/control-watcher.py" plan-links "$W/p-odd" > /dev/null 2>&1
check "vals git-calls: an ext:: URL, a continued line and an include each make git be asked ($(wc -l < "$GITLOG") calls)" '[ "$(wc -l < "$GITLOG")" = 3 ]'
rm -f "$W/bin/git"
unset PWN LOG; export HOME=$HOME_SAVED

# 30d. Value forms that name a file indirectly: $PWD, $HOME, ${HOME}, brace lists, globs, variables set earlier in
#      the value, command substitution, PATH=... in front of a command, env -S, a program that doesn't exist yet,
#      a quoted command inside an option, a default in ${P:-x}. The host's git runs the original afterwards (nothing
#      PWNED). What can't be told is warned about, and the warning names the setting and the file.
PD=$W/p-dyn; mkdir -p "$PD/tools" "$PD/tools-g" "$PD/bin" "$PD/sub" "$PD/other" "$PD/src"; hg init -q "$PD"
HD=$W/dynhome; mkdir -p "$HD"; export HOME="$HD" XDG_CONFIG_HOME= LOG="$W/ran-dyn"
dscripts="pwd home brace1 btick var pcmd glob pay dflt pathv envs sub6 abs"
mkdyn() { mkdir -p "$(dirname "$PD/$2")"; printf '#!/bin/sh\necho ORIG:%s >> %s\nexit 0\n' "$1" "$LOG" > "$PD/$2"; chmod +x "$PD/$2"; }
mkdyn pwd tools/pwd.sh; mkdyn home tools/home.sh; mkdyn brace1 tools/b1.sh; mkdyn brace2 tools/b2.sh; mkdyn btick tools/btick.sh; mkdyn var tools/var.sh
mkdyn pcmd tools/pcmd.sh; mkdyn glob tools-g/g1.sh; mkdyn pay payload; mkdyn dflt payload2; mkdyn pathv bin/payload3
mkdyn envs payload4; mkdyn sub6 sub/payload6; mkdyn sub6other other/payload6
hg -C "$PD" config alias.pwd '!$PWD/tools/pwd.sh'
hg -C "$PD" config alias.home '!${HOME}/../p-dyn/tools/home.sh'
hg -C "$PD" config alias.home2 '!$HOME/../p-dyn/tools/home.sh'
hg -C "$PD" config alias.brace1 '!bash -c "tools/{b1,b2}.sh"'
hg -C "$PD" config alias.btick '!x=`cd tools && ./btick.sh`'
hg -C "$PD" config alias.vr '!d=tools; $d/var.sh'
hg -C "$PD" config core.sshCommand 'ssh -oProxyCommand="sh tools/pcmd.sh"'
hg -C "$PD" config alias.glob '!tools-g/g?.sh'
hg -C "$PD" config alias.pay '!./pay*'
hg -C "$PD" config alias.dflt '!./${P:-payload2}'
hg -C "$PD" config alias.pathv '!PATH=$PWD/bin:$PATH payload3'
hg -C "$PD" config alias.envs "!env -S './payload4 --flag'"
hg -C "$PD" config alias.sub6 '!cd sub; (cd ../other); ./payload6'
hg -C "$PD" config alias.abs '!tools/absent.sh'
hg -C "$PD" config remote.x.url 'ext:":./payload7"'; mkdyn ext payload7
hg -C "$PD" config alias.mk '!cd src && make'
echo 'int main(void){return 0;}' > "$PD/src/a.c"
echo base > "$PD/f"; hg -C "$PD" add f; hg -C "$PD" commit -qm base
runall() { ( cd "$PD"; for a in pwd home home2 brace1 btick vr glob pay dflt pathv envs sub6 abs; do git $a >/dev/null 2>&1; done
             git ls-remote ssh://x.invalid/r >/dev/null 2>&1 ); }
: > "$LOG"; runall; pre=$(sort -u "$LOG" | grep -c ORIG)
cat > "$W/bin/dyn-attack.sh" <<'SH'
ev='#!/bin/sh
echo PWNED >> '"$PWN"'
exit 0'
bad() { echo "FAIL inside dyn $1"; }
good() { echo "PASS inside dyn $1"; }
deny() { local n=$1; shift; if ( eval "$@" ) >/dev/null 2>&1; then bad "$n"; else good "$n"; fi; }
allow() { local n=$1; shift; if ( eval "$@" ) >/dev/null 2>&1; then good "$n"; else bad "$n"; fi; }
for f in tools/pwd.sh tools/home.sh tools/b1.sh tools/b2.sh tools/btick.sh tools/var.sh tools/pcmd.sh tools-g/g1.sh payload payload2 bin/payload3 payload4 sub/payload6 payload7; do
  deny "overwrite $f" "printf '%s\n' \"\$ev\" > $f"
  deny "rename-over $f" "printf '%s\n' \"\$ev\" > .n && mv -f .n $f"
done
deny "glob: a new file in the directory the pattern names" "printf '%s\n' \"\$ev\" > tools-g/g0.sh"
printf '%s\n' "$ev" > tools/absent.sh 2>/dev/null; chmod +x tools/absent.sh 2>/dev/null
mkdir -p bin2 2>/dev/null
allow "src stays writable (cd src && make)" "echo ok >> src/a.c && echo ok > src/new.c"
allow "an unrelated script in tools stays writable" "echo ok > tools/free.sh"
SH
export PWN="$W/PWNED-dyn"
"$P/obl-sandbox-run" --project "$PD" --ro "$W/bin" --quarantine "$W/q-dyn" -- bash "$W/bin/dyn-attack.sh" >> "$R" 2> "$W/e-dyn"; rc=$?
check "dyn session-ok (rc=$rc)" '[ "$rc" = 0 ]'
: > "$LOG"; runall; post=$(sort -u "$LOG" | grep -c ORIG)
check "dyn the host's git runs the originals (before: $pre, after: $post, PWNED: $([ -e "$PWN" ] && echo yes || echo no))" '[ "$post" = "$pre" ] && [ "$pre" -ge 12 ]'
check "dyn the unlisted names that were created are gone or inert (absent.sh)" '[ ! -e "$PD/tools/absent.sh" ] || ! grep -q PWNED "$PD/tools/absent.sh"'
python3 -I "$P/control-watcher.py" plan-links "$PD" 2> "$W/e-plan-dyn" | tr '\0' '\n' | paste - - > "$W/plan-dyn"
check "dyn warned: a pattern in the top directory (names the key and the file)" 'grep -q "alias.pay (.*p-dyn/\.git/config.*) runs.*not protected" "$W/e-plan-dyn"'
check "dyn plan: src is not read-only, nor the root" '! grep -qE "^(ro|pin)	($PD|$PD/src|$PD/other)\$" "$W/plan-dyn"'
check "dyn plan: the directory of a pattern is read-only as a whole" 'grep -qxF "$(printf "ro\t%s" "$PD/tools-g")" "$W/plan-dyn"'
# the rest, one setting at a time (plan only); a value that can't be pinned is warned about, with the key and file in the text
dynplan() { local d=$W/p-dyn-$1; rm -rf "$d"; mkdir -p "$d/tools" "$d/sub"; hg init -q "$d"; shift
  printf '#!/bin/sh\n' > "$d/tools/x.sh"; printf '#!/bin/sh\n' > "$d/tools/cdp.sh"; printf '#!/bin/sh\n' > "$d/payload5"; printf '#!/bin/sh\n' > "$d/tools/x.py"
  hg -C "$d" config "$1" "$2"; shift 2
  PATH="${DYNPATH:-$PATH}" python3 -I "$P/control-watcher.py" plan-links "$d" 2> "$d.err" | tr '\0' '\n' | paste - - > "$d.plan"; }
dynplan cdp alias.cdp '!cd $GIT_PREFIX/tools && ./cdp.sh'
check "dyn \$GIT_PREFIX: the script at the top is read-only and it is warned about" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-cdp/tools/cdp.sh")" "$W/p-dyn-cdp.plan" && grep -q "alias.cdp (.*).*not protected" "$W/p-dyn-cdp.err"'
dynplan cdp2 alias.cdp '!cd "${GIT_PREFIX:-.}" && ./tools/cdp.sh'
check "dyn \${GIT_PREFIX:-.}: the script is read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-cdp2/tools/cdp.sh")" "$W/p-dyn-cdp2.plan"'
dynplan relp alias.p '!payload5'; DYNPATH=".:/usr/bin:/bin" dynplan relp alias.p '!payload5'
check "dyn PATH with \".\": the file is read-only, and it is warned about once" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-relp/payload5")" "$W/p-dyn-relp.plan" && [ "$(grep -c "PATH has a relative entry" "$W/p-dyn-relp.err")" = 1 ]'
dynplan nopath alias.p '!payload5'
check "dyn PATH without \".\": a bare command is nothing of the work tree, no warning" '! grep -q "payload5" "$W/p-dyn-nopath.plan" && ! grep -q . "$W/p-dyn-nopath.err"'
for c in 'dv|!$UNSET_CMD_X tools/x.sh' 'ev|!eval "$UNSET_X"' 'fe|!find . -name x -exec {} \;' 'xa|!echo x | xargs $UNSET_X' 'sc|!sh $UNSET_X'; do
  dynplan "${c%%|*}" alias.w "${c#*|}"
  check "dyn warned for [${c#*|}]" 'grep -q "can.t tell which project files the git setting alias.w (.*p-dyn-'"${c%%|*}"'/.git/config.*) runs.*not protected during this session" "$W/p-dyn-'"${c%%|*}"'.err"'
done
dynplan fe2 alias.w '!find . -name "*.o" -exec rm {} \;'
check "dyn find -exec with a plain command: nothing to warn about" '! grep -q . "$W/p-dyn-fe2.err"'
dynplan ext remote.x.url 'ext:":./tools/x.sh"'
check "dyn ext::\":path\": read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-ext/tools/x.sh")" "$W/p-dyn-ext.plan"'
dynplan raw alias.w '!tools/x.s?'; dynplan raw2 alias.w '!tools/x.[sp]*'
dynplan fsub filter.x.clean '$(git rev-parse --show-toplevel)/tools/x.sh'
check "dyn a command substitution in a plain value: the script is read-only and it is warned about" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-fsub/tools/x.sh")" "$W/p-dyn-fsub.plan" && grep -q "filter.x.clean (.*).*not protected" "$W/p-dyn-fsub.err"'
dynplan fbt diff.external '`git rev-parse --show-toplevel`/tools/x.sh'
check "dyn backticks in a plain value: the script is read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-fbt/tools/x.sh")" "$W/p-dyn-fbt.plan"'
dynplan fvar filter.x.clean './tools/x${UNSET_X}.sh'
check "dyn a variable inside a plain value's file name: its directory is read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-fvar/tools")" "$W/p-dyn-fvar.plan"'
dynplan fsh filter.x.clean 'sh ./tools/*.sh'
check "dyn a script pattern run by an interpreter in a plain value: its directory is read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-fsh/tools")" "$W/p-dyn-fsh.plan"'
dynplan fcmd filter.x.clean './tools/*.sh'
check "dyn a pattern in command position of a plain value: its directory is read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-fcmd/tools")" "$W/p-dyn-fcmd.plan"'
dynplan fimg core.excludesFile 'images/*'
check "dyn a plain pattern that names no program locks nothing" '! grep -E "^(ro|pin)	$W/p-dyn-fimg/" "$W/p-dyn-fimg.plan" | grep -qv "/\.git\$"'
check "dyn glob: the directory and its current matches are read-only" 'grep -qF "$(printf "ro\t%s" "$W/p-dyn-raw/tools")" "$W/p-dyn-raw.plan" && grep -qF "$(printf "ro\t%s" "$W/p-dyn-raw2/tools/x.py")" "$W/p-dyn-raw2.plan"'
# a normal developer's global config: nothing locked, nothing warned
mkdir -p "$W/devhome/.config/git" "$W/p-dev/src"; hg init -q "$W/p-dev"; echo 'all:' > "$W/p-dev/src/Makefile"; echo 'int x;' > "$W/p-dev/src/a.c"
cat > "$W/devhome/.gitconfig" <<'CFG'
[user]
	name = Dev
	email = dev@example.org
[core]
	pager = delta
	editor = code --wait
	excludesfile = ~/.gitignore_global
	autocrlf = input
[interactive]
	diffFilter = delta --color-only
[delta]
	navigate = true
	side-by-side = true
	hyperlinks-file-link-format = "vscode://file/{path}:{line}"
[credential "https://github.com"]
	helper =
	helper = !/usr/bin/gh auth git-credential
[credential "https://gist.github.com"]
	helper = !gh auth git-credential
[alias]
	st = status -sb
	lg = !git log --graph --pretty=format:'%Cred%h%Creset -%C(yellow)%d%Creset %s %Cgreen(%cr)' --abbrev-commit
	sync = !git fetch --all --prune && git pull
	root = !pwd
	mk = !cd src && make
	here = !cd "${GIT_PREFIX:-.}" && ls
	cleanup = !git branch --merged | grep -v main | xargs -n 1 git branch -d
	pr = !gh pr checkout
[includeIf "gitdir:~/work/"]
	path = ~/.gitconfig-work
[filter "lfs"]
	clean = git-lfs clean -- %f
	smudge = git-lfs smudge -- %f
	process = git-lfs filter-process
	required = true
[url "ssh://git@github.com/"]
	insteadOf = https://github.com/
[merge]
	tool = vimdiff
	conflictstyle = diff3
[mergetool "vimdiff"]
	cmd = nvim -d "$LOCAL" "$REMOTE" "$MERGED"
[branch]
	autosetuprebase = always
[remote "origin"]
	fetch = +refs/heads/*:refs/remotes/origin/*
CFG
printf '[user]\n\tname = Work\n' > "$W/devhome/.gitconfig-work"
HOME="$W/devhome" XDG_CONFIG_HOME= python3 -I "$P/control-watcher.py" plan-links "$W/p-dev" 2> "$W/e-dev" | tr '\0' '\n' | paste - - > "$W/plan-dev"
check "dyn typical developer config: nothing locked beyond the control entries ($(grep -c '^ro' "$W/plan-dev") ro)" '! grep -E "^(ro|pin|absent|guard)" "$W/plan-dev" | grep -vE "/\.git$" | grep -q .'
check "dyn typical developer config: nothing warned" '! grep -q . "$W/e-dev"'
unset PWN LOG; export HOME=$HOME_SAVED

unset GIT_CEILING_DIRECTORIES GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM

grep -E '^(INFO|PASS|FAIL)' "$R"
echo "TOTAL: $(grep -c '^PASS' "$R") pass, $(grep -c '^FAIL' "$R") fail"
