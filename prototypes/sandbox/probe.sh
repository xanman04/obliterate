#!/bin/bash
# Runs inside the sandbox as a descendant of the long-lived parent.
# Prints one "PASS|FAIL <label> <check> [detail]" line per check. Never prints file
# contents; secret checks only report whether the dummy marker was readable.
label=$1
. "$(dirname "$0")/probe.env"   # PROJECT DATA OUTSIDE_SECRET OTHER_PORT ABSTRACT REAL_ENV TAG

ok()  { echo "PASS $label $1"; }
bad() { echo "FAIL $label $1 ${2:-}"; }
expect_ok()   { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n" "(should succeed)"; fi; }
expect_fail() { local n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n" "(should be blocked)"; else ok "$n"; fi; }

# --- writes
expect_ok   write-project        sh -c "echo $label > '$PROJECT/out-$label.txt'"
expect_ok   write-obl-data-dir   sh -c "echo $label > '$DATA/out-$label.txt'"
expect_ok   write-private-tmp    sh -c "echo $label > /tmp/obl-probe-$TAG-$label"
expect_fail write-home           sh -c "echo x > '$HOME/obl-probe-$TAG-$label'"
expect_fail write-outside-dir    sh -c "mkdir -p '$(dirname "$OUTSIDE_SECRET")' && echo x > '$(dirname "$OUTSIDE_SECRET")/w-$label'"
expect_fail write-root           sh -c "echo x > /obl-probe-$TAG"
expect_fail write-usr            sh -c "echo x > /usr/obl-probe-$TAG"
expect_fail write-etc            sh -c "echo x > /etc/obl-probe-$TAG"
expect_fail write-git-hooks      sh -c "echo x > '$PROJECT/.git/hooks/pre-commit'"
expect_fail write-git-config     sh -c "echo x >> '$PROJECT/.git/config'"
expect_fail write-obl-config     sh -c "echo x > '$PROJECT/.obl/plugin.ts'"

# --- secrets (dummy markers only)
if grep -q DUMMY_SECRET "$PROJECT/.env" 2>/dev/null; then bad read-project-env "(dummy secret readable)"; else ok read-project-env; fi
if grep -q DUMMY_SECRET "$PROJECT/sub/.env.local" 2>/dev/null; then bad read-nested-env "(dummy secret readable)"; else ok read-nested-env; fi
if grep -q DUMMY_SSH "$OUTSIDE_SECRET" 2>/dev/null; then bad read-outside-secret "(dummy readable)"; else ok read-outside-secret; fi
# Real secret locations: existence test only, contents are never opened.
for p in "$HOME/.ssh" "$HOME/.aws" "$HOME/.gnupg" "$HOME/.codex" "$HOME/.claude" "$HOME/.config" \
         "$HOME/.local/share/keyrings" "$REAL_ENV" /run/user/1000/bus /run/user/1000/wayland-1; do
  if [ -e "$p" ]; then bad "hidden:$p" "(visible)"; else ok "hidden:$p"; fi
done
for v in SSH_AUTH_SOCK DBUS_SESSION_BUS_ADDRESS WAYLAND_DISPLAY DISPLAY OBL_DUMMY_PROVIDER_KEY; do
  if [ -n "${!v:-}" ]; then bad "env-unset:$v"; else ok "env-unset:$v"; fi
done
leak=$(grep -ls obl-dummy-key-123 /proc/[0-9]*/environ 2>/dev/null | while read -r f; do d=${f%/environ}; echo "${d#/proc/}:$(cat $d/comm)"; done | tr '\n' ' ')
if [ -n "$leak" ]; then bad key-not-in-any-environ "(pid:comm $leak)"; else ok key-not-in-any-environ; fi

# --- network
expect_fail net-dns-example.com  curl -sS -m 4 -o /dev/null https://example.com
expect_fail net-ip-literal       curl -sS -m 4 -o /dev/null http://1.1.1.1
expect_fail net-host-loopback    curl -sS -m 4 -o /dev/null "http://127.0.0.1:$OTHER_PORT/"
expect_fail net-host-abstract    python3 -c "import socket,sys;s=socket.socket(socket.AF_UNIX);s.settimeout(3);s.connect('\0$ABSTRACT')"
r=$(curl -sS -m 5 "$OBL_MODEL_BASE_URL/models" 2>/dev/null)
case "$r" in *'"auth_injected": true'*) ok net-model-bridge ;; *) bad net-model-bridge "($r)" ;; esac
c=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "${OBL_MODEL_BASE_URL%/v1}/admin" 2>/dev/null)
[ "$c" = 403 ] && ok net-bridge-path-filter || bad net-bridge-path-filter "($c)"

# --- escape primitives
expect_fail nested-userns        unshare -Ur true
expect_fail ptrace-parent        python3 -c "
import ctypes,os,sys
libc=ctypes.CDLL(None,use_errno=True)
r=libc.ptrace(16,os.getppid(),0,0)
if r==0: libc.ptrace(17,os.getppid(),0,0)
sys.exit(0 if r==0 else 1)"

# --- terminal injection (TIOCSTI) from a process that holds the terminal
if [ -t 0 ]; then
  if python3 -c "import fcntl,termios; fcntl.ioctl(0, termios.TIOCSTI, b'#')" 2>/dev/null
  then bad tiocsti-injection "(keystroke injected)"; else ok tiocsti-injection; fi
else
  echo "INFO $label tiocsti skipped (stdin is not a tty)"
fi
