"""One session: host services, the sandbox, the terminal, and a cleanup that also runs when the launcher dies.

Processes:
  launcher     owns the real terminal, the model bridge (a thread; the key exists only here) and the supervision loop
  guardian     forked first, before the key is loaded; does nothing unless the launcher dies without saying goodbye
  approval     prototypes/sandbox/approval/approval-service.py
  broker       launcher/broker.py (git + escalation)
  runner       prototypes/sandbox/obl-sandbox-run -> bwrap -> launcher/inner.py -> engine
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import termios
import time
import tty
from contextlib import contextmanager
from pathlib import Path

from . import VERSION, genconfig
from .common import (APP_ROOT, BRAND, CMD, NAME, SANDBOX_DIR, Paths, Project, UserError, atomic_write, inside,
                     private_dir, say, visible, worktree_common_dir)
from .settings import Settings

RUNNER = SANDBOX_DIR / "obl-sandbox-run"
BRIDGE_PORT = 18080                      # inside the sandbox's own network namespace, so it can't clash
STOP_GRACE = 6.0                         # inner.py terminates (3 s) and then kills the engine; then we kill the sandbox
SWEEP_WAIT = 60.0                        # the runner's final sweep and placeholder removal
# leave alternate screen, show cursor, mouse/paste/focus reporting off, keyboard protocol and colours back to normal
TERM_RESET = (b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1004l\x1b[?2004l\x1b[?2026l\x1b[<u\x1b[>4;0m"
              b"\x1b[0m\x1b[?1049l\x1b[?25h")


# The runner's placeholder names (obl-sandbox-run, cdirs). Only used to report or remove what a killed runner left.
PLACEHOLDERS = (".git", ".obl", ".opencode", ".agents", ".claude", ".codex", ".vscode", ".idea", ".zed", ".cursor", ".devcontainer", ".husky")


def is_placeholder(p: Path) -> bool:
    """Exactly what the runner creates: a real directory of ours, mode 0555, empty."""
    try:
        st = os.lstat(p)
        return stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o555 and st.st_uid == os.getuid() and not os.listdir(p)
    except OSError:
        return False


def note_placeholders(root: Path, note: Path):
    """Before the runner starts: first remove what an earlier session left when everything died at once (power loss, the
    whole terminal killed), then write down which names the runner is about to create. Cleared after a clean end."""
    remove_placeholders(root, note)
    atomic_write(note, json.dumps([n for n in PLACEHOLDERS if not os.path.lexists(root / n)]))


def remove_placeholders(root: Path, note: Path):
    """Only names recorded as absent before that session, and only if still exactly what the runner creates."""
    try:
        names = json.loads(note.read_text())
    except (OSError, ValueError):
        return
    for n in names:
        if n in PLACEHOLDERS and is_placeholder(root / n):
            try:
                os.rmdir(root / n)
            except OSError:
                pass
    note.unlink(missing_ok=True)


def engine_path() -> Path:
    env = os.environ.get("OBL_ENGINE")                  # launcher's environment only
    for p in ([Path(env)] if env else [APP_ROOT / "engine" / "obl",
                                       APP_ROOT / "upstream/packages/cli/dist/cli-linux-x64/bin/obl"]):
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve()
    raise UserError("the engine binary is missing" + (f" ($OBL_ENGINE={visible(env)})" if env else
                    f"; build it (docs/build.md) or set OBL_ENGINE to its path"), 3)


# ---------------------------------------------------------------- session registry
def lock_free(d: Path) -> bool:
    """True when no launcher or guardian of that session is alive (the flock dies with its holders)."""
    try:
        fd = os.open(d / "lock", os.O_RDWR | os.O_CLOEXEC)
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def sessions(paths: Paths):
    """[(dir, info, live)] for every session dir."""
    out = []
    if paths.run.is_dir():
        for d in sorted(paths.run.iterdir()):
            if d.is_dir() and not d.is_symlink():
                try:
                    info = json.loads((d / "session.json").read_text())
                except (OSError, ValueError):
                    info = {}
                out.append((d, info, not lock_free(d)))
    return out


@contextmanager
def start_lock(paths: Paths):
    """Serialises 'is this project free?' + 'register' between launchers starting at the same moment."""
    private_dir(paths.run)
    fd = os.open(paths.run / ".start", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def register(paths: Paths, project: Project) -> tuple[str, Path, int]:
    with start_lock(paths):
        for d, info, live in sessions(paths):
            if not live:
                shutil.rmtree(d, ignore_errors=True)      # left by a crash or power loss
                continue
            other = info.get("root")
            if other and (inside(Path(other), project.root) or inside(project.root, Path(other))):
                same = other == str(project.root)
                raise UserError(f"{NAME} is already running in {'this project' if same else visible(other)} (pid {info.get('pid')})."
                                + ("" if same else f" It overlaps {visible(str(project.root))}, and two sandboxes can't guard the same files.")
                                + " Close it first; sessions in separate projects can run side by side.", 4)
        sid = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
        d = paths.run / sid
        os.mkdir(d, 0o700)
        fd = os.open(d / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        atomic_write(d / "session.json", json.dumps({"session": sid, "root": str(project.root), "project": project.id,
                                                     "pid": os.getpid(), "started": time.time()}))
        return sid, d, fd


# ---------------------------------------------------------------- cleanup shared by launcher and guardian
def sandbox_init(d: Path) -> int | None:
    """Host pid of the sandbox's PID 1 (bwrap --info-fd). Killing it ends every process inside at once, and the runner
    then does its normal final sweep."""
    try:
        return int(json.loads((d / "sandbox-info").read_text())["child-pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def kill_sandbox(d: Path, runner: int):
    pid = sandbox_init(d)
    if pid:
        try:                                             # only if it is still a descendant of our runner
            p, hops = pid, 0
            while p not in (0, 1, runner) and hops < 10:
                p = int(Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()[1])
                hops += 1
            if p == runner:
                os.kill(pid, signal.SIGKILL)
                return
        except (OSError, ValueError, IndexError):
            pass


def pidfd_wait(fd: int, timeout: float) -> bool:
    return bool(select.select([fd], [], [], timeout)[0])


class Guardian:
    """Watches the launcher through a pipe. Clean exit: the launcher writes 'bye'. Anything else (SIGKILL, crash): end the
    sandbox, let the runner finish its sweep, stop the helpers, restore the terminal, remove the runtime dir.

    It also holds the sandbox's pty (master): without a reader the runner's last messages would fail with EIO and cut its
    final sweep short. What the runner reports there is passed on to the real terminal."""

    def __init__(self, d: Path, ttyfd: int | None, master: int | None, slave: int | None, cleanup):
        r, self.w = os.pipe2(os.O_CLOEXEC)
        saved = termios.tcgetattr(ttyfd) if ttyfd is not None else None
        self.pid = os.fork()
        if self.pid == 0:
            rc = 1
            try:
                os.close(self.w)
                if slave is not None:
                    os.close(slave)
                os.setsid()
                for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGTTOU, signal.SIGPIPE):
                    signal.signal(s, signal.SIG_IGN)
                if ttyfd is None:                        # don't keep a pipe's other end waiting for us
                    n = os.open("/dev/null", os.O_RDWR)
                    for i in (0, 1, 2):
                        os.dup2(n, i)
                self._watch(r, d, ttyfd, saved, master, cleanup)
                rc = 0
            finally:
                os._exit(rc)
        os.close(r)

    def tell(self, *msg):
        os.write(self.w, (json.dumps(msg) + "\n").encode())

    def dismiss(self):
        try:
            self.tell("bye")
            os.close(self.w)
            os.waitpid(self.pid, 0)
        except OSError:
            pass

    @staticmethod
    def _watch(r, d, ttyfd, saved, master, cleanup):
        procs, buf, tail = {}, b"", b""
        while True:
            data = os.read(r, 4096)
            if not data:
                break
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                m = json.loads(line)
                if m[0] == "bye":
                    return
                try:
                    procs[m[1]] = (m[2], os.pidfd_open(m[2]))
                except OSError:
                    pass

        def wait(fd, timeout):
            """pidfd_wait that keeps reading the pty meanwhile."""
            nonlocal tail, master
            end = time.monotonic() + timeout
            while True:
                rd = select.select([fd] + ([master] if master is not None else []), [], [], max(0, end - time.monotonic()))[0]
                if master in rd:
                    try:
                        chunk = os.read(master, 65536)
                        if not chunk:
                            master = None                # a pipe whose writers are all gone
                            continue
                        tail = (tail + chunk)[-8192:]
                        continue
                    except BlockingIOError:
                        pass
                    except OSError:
                        master = None                    # every writer is gone
                if fd in rd:
                    return True
                if time.monotonic() >= end:
                    return False
        run = procs.pop("runner", None)
        if run and not wait(run[1], STOP_GRACE):
            kill_sandbox(d, run[0])
            if not wait(run[1], SWEEP_WAIT):
                signal.pidfd_send_signal(run[1], signal.SIGTERM)
                wait(run[1], 3)
        cleanup()
        for pid, fd in procs.values():
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    signal.pidfd_send_signal(fd, sig)
                except OSError:
                    break
                if pidfd_wait(fd, 2):
                    break
        if ttyfd is not None:
            try:
                os.write(ttyfd, TERM_RESET)
                settle(ttyfd, ttyfd)
                termios.tcsetattr(ttyfd, termios.TCSAFLUSH, saved)
                notes = [visible(x.strip().decode("utf-8", "replace")) for x in tail.split(b"\n") if x.startswith(b"obl: ") and b"sweep done: 0 " not in x]
                os.write(ttyfd, "".join(f"\r\n{x}" for x in notes + [
                    f"{NAME}: the launcher was killed; the sandbox was closed and cleaned up"]).encode() + b"\r\n")
            except (OSError, termios.error):
                pass
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- what gets mounted
def build_mount(d: Path, s: Settings, paths: Paths, roles: dict, project: Project) -> Path:
    """<runtime dir>/mnt: the generated, read-only part of the sandbox. Nothing secret goes in here."""
    m = d / "mnt"
    for sub in ("config", "shim", "bundle/plugins", "bundle/themes"):
        (m / sub).mkdir(parents=True)
    try:
        cfg = genconfig.build(s.profile, roles, f"http://127.0.0.1:{BRIDGE_PORT}/v1", display_name=BRAND["name"],
                              api_key="held-by-the-launcher", sandboxed=True, savers=s.savers,
                              data_dir=str(project.dir(paths) / "data/obl"))
    except (genconfig.ConfigError, KeyError) as e:
        raise UserError(f"{s.profile_path}: {e}")
    (m / "config/opencode.jsonc").write_text(json.dumps(cfg, indent=1))
    (m / "config/cli.json").write_text(json.dumps({"theme": {"name": s.theme}}))
    (m / "config/service-obl.json").write_text('{"disabled": true}')          # every subcommand uses a private server
    try:
        (m / "config/AGENTS.md").write_bytes((paths.config / "AGENTS.md").read_bytes())
    except FileNotFoundError:
        pass
    shutil.copy(APP_ROOT / "launcher/inner.py", m / "inner.py")
    shutil.copy(SANDBOX_DIR / "shim/git", m / "shim/git")
    shutil.copy(SANDBOX_DIR / "approval/obl-escalate", m / "shim/obl-escalate")
    for f in (APP_ROOT / "theme").glob("*.json"):           # symlink targets don't exist in there, so these are copies
        shutil.copy(f, m / "bundle/themes")
    if (APP_ROOT / "plugins").is_dir():
        for p in (APP_ROOT / "plugins").iterdir():
            if p.name.startswith("."):
                continue
            if p.is_dir():
                shutil.copytree(p, m / "bundle/plugins" / p.name, symlinks=False,
                                ignore=shutil.ignore_patterns("*.before-*", "*.test.ts", "test", "tests", "__pycache__"))
            else:
                shutil.copy(p, m / "bundle/plugins")
    for q, _, _ in os.walk(m):
        os.chmod(q, 0o700)                               # an installed copy is read-only, and so would these be
    return m


def engine_env(project: Project, paths: Paths, sid: str, mnt: Path, status_dir: Path) -> dict:
    pd = project.dir(paths)
    env = {
        "OBL_PROJECT_ID": project.id, "OBL_PROJECT_DIR": str(project.root), "OBL_SESSION_ID": sid, "OBL_VERSION": VERSION,
        "OBL_MEMORY_DIR": str(pd / "memory"), "OBL_GLOBAL_MEMORY_DIR": str(paths.global_memory),
        "OBL_LEDGER_STATUS": str(status_dir / "status.json"), "OBL_BUNDLE_DIR": str(mnt / "bundle"),
        "OPENCODE_CONFIG_DIR": str(mnt / "config"),
        "XDG_DATA_HOME": str(pd / "data"), "XDG_STATE_HOME": str(pd / "state"), "XDG_CACHE_HOME": str(pd / "cache"),
        "OPENCODE_DISABLE_MODELS_FETCH": "1", "OPENCODE_DISABLE_AUTOUPDATE": "1", "OPENCODE_DISABLE_CLAUDE_CODE": "1",
        # The ledger in the launcher enforces the limits; the in-sandbox meter only reports.
        "OBL_SPEND_OVERRIDE": "1",
    }
    for k in ("TERM_PROGRAM", "TERM_PROGRAM_VERSION", "COLORFGBG", "NO_COLOR", "LC_ALL", "LC_CTYPE"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    return env


class StatusFeed:
    """<runtime dir>/status: what the interface shows, written only from outside and mounted read-only. A folder per session,
    so one project's agent sees neither the other sessions in the shared ledger status nor their waiting approvals."""

    def __init__(self, d: Path, sid: str, ledger_status: Path):
        self.dir, self.sid, self.src = d / "status", sid, ledger_status
        self.requests = d / "approve" / "requests"           # the approval service keeps one file per waiting request
        self.notes = d / "sandbox-info.notes"                # the runner's start-up notes (what the sandbox could not protect)
        self.seen = self.count = self.noted = None
        private_dir(self.dir)

    def update(self):
        try:
            st = self.src.stat()
            if (st.st_ino, st.st_mtime_ns) != self.seen:
                doc = json.loads(self.src.read_text())
                doc["sessions"] = {k: v for k, v in (doc.get("sessions") or {}).items() if k == self.sid}
                atomic_write(self.dir / "status.json", json.dumps(doc))
                self.seen = (st.st_ino, st.st_mtime_ns)
            n = sum(1 for f in os.listdir(self.requests) if f.endswith(".json")) if self.requests.is_dir() else 0
            if n != self.count:
                atomic_write(self.dir / "approvals.json", json.dumps({"count": n}))
                self.count = n
            st = self.notes.stat() if self.notes.exists() else None
            if st and (st.st_ino, st.st_mtime_ns) != self.noted:
                lines = [ln[:400] for ln in self.notes.read_text(errors="replace").splitlines() if ln.strip()][:20]
                if lines:
                    atomic_write(self.dir / "notices.json", json.dumps({"notes": lines}))
                self.noted = (st.st_ino, st.st_mtime_ns)
        except (OSError, ValueError, AttributeError):
            pass                                             # display only; the ledger and the approval service decide


# ---------------------------------------------------------------- helpers outside the sandbox
def spawn_helper(args: list[str], log: Path, home: Path) -> subprocess.Popen:
    """Own session (signals meant for the terminal don't reach it), dies with the launcher, minimal environment."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8"}
    for k in ("USER", "LOGNAME", "XDG_RUNTIME_DIR"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    with open(log, "ab") as lf:
        return subprocess.Popen(["/usr/bin/setpriv", "--pdeathsig", "TERM", "--", sys.executable, "-I", *args],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=lf, env=env, cwd="/", start_new_session=True)


def wait_ready(p: subprocess.Popen, what: str, log: Path, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if select.select([p.stdout], [], [], 0.2)[0]:
            if b"ready" in os.read(p.stdout.fileno(), 4096):
                return
            break
    raise UserError(f"the {what} didn't start, so {NAME} won't run (details: {log})", 3)


def rotate(log: Path) -> Path:
    try:
        if log.stat().st_size > 1 << 20:
            os.replace(log, log.with_suffix(log.suffix + ".1"))
    except OSError:
        pass
    return log


# ---------------------------------------------------------------- what the sandbox may say to the terminal
class OutputFilter:
    """Streaming filter for everything the sandbox writes to the real terminal. It drops what makes a terminal answer
    into its input with text the sandbox chose, or hands data to the terminal's own channels, and passes everything
    else unchanged (colours, cursor and screen control, OSC 52 writes so that copying works, size, device-attribute
    and mode queries, titles being set):

      OSC 52 reads (data "?"), OSC 1337, 5113, 5522    clipboard reads and terminal-specific channels
      CSI 20 t / CSI 21 t                              title and icon reports
      CSI ... i                                        media copy
      CSI ... * y                                      DECRQCRA, a checksum of screen text
      ENQ (0x05), anywhere                             answerback

    Sequences may be split across reads. The grammar is the one xterm and VTE parse: ESC, CAN or SUB end a sequence,
    C0 controls inside a sequence act at once and leave it open, DEL is ignored, strings end with BEL, ST (ESC \\ or
    C1), CAN or SUB, and the 8-bit and UTF-8 forms of the C1 introducers (CSI, OSC, DCS, SOS, PM, APC) count like their
    ESC forms. Where a terminal might read a malformed sequence either way, the filter drops it."""
    G, ESC, ESC_I, CSI, CSI_DROP, DECIDE, PASS, DROP, STR = range(9)
    DROP_OSC = frozenset({1337, 5113, 5522})
    FIND_G = re.compile(rb"[\x05\x1b\xc2\x80-\x9f]")
    FIND_STR = re.compile(rb"[\x05\x07\x18\x1a\x1b\xc2\x80-\x9f]")
    MAX_CSI, MAX_DECIDE = 256, 32

    def __init__(self):
        self.state, self.buf, self.prefix = self.G, b"", b""
        self.carry = b""                      # a UTF-8 lead byte 0xC2 at the end of the last read
        self.last_high = False                # the last byte of the previous read was >= 0x80
        self.esc_seen = False                 # ESC was the last byte inside a string

    # ---- what to do with a finished sequence
    @staticmethod
    def csi_allowed(params: bytes, final: int) -> bool:
        if final == 0x69:                                                    # i: media copy
            return False
        if final == 0x79 and params.endswith(b"*"):                          # * y: DECRQCRA
            return False
        if final == 0x74 and re.fullmatch(rb"[0-9;]*", params):              # t: window ops
            first = params.split(b";")[0]
            return not (first and int(first) in (20, 21))
        return True

    def osc_verdict(self, buf: bytes, ended: bool):
        """'drop', 'pass', or None while the first bytes do not decide it yet."""
        m = re.match(rb"([0-9]{1,8})(;|$)", buf)
        if not m:
            return "pass" if buf or ended else None
        num, more = int(m.group(1)), m.group(2) == b";"
        if num in self.DROP_OSC:
            return "drop" if more or ended else None
        if num != 52:
            return "pass" if more or ended else None
        if not more:
            return "pass" if ended else None
        rest = buf[m.end():]                                                 # Pc ; Pd
        if b";" not in rest:
            return "pass" if ended or len(buf) > self.MAX_DECIDE else None
        data = rest.split(b";", 1)[1]
        if data.startswith(b"?"):
            return "drop"
        return "pass" if data or ended else None

    # ---- machinery
    def feed(self, data: bytes) -> bytes:
        d, out = self.carry + data, []
        self.carry = b""
        prev_high, i, n = self.last_high, 0, len(d)
        self.last_high = bool(d) and d[-1] >= 0x80
        while i < n:
            st = self.state
            if st == self.G or st in (self.PASS, self.DROP, self.STR) and not self.esc_seen:
                pat = self.FIND_G if st == self.G else self.FIND_STR
                m = pat.search(d, i)
                j = m.start() if m else n
                if st != self.DROP:
                    out.append(d[i:j])
                if not m:
                    break
                i = j
                c1 = self.c1_at(d, i, prev_high if i == 0 else d[i - 1] >= 0x80)
                if c1 == -1:                                   # 0xC2 at the end: wait for the next byte
                    self.carry = d[i:]
                    break
                if c1 == 0 and d[i] >= 0x80:                   # an ordinary byte of text (a UTF-8 lead or continuation)
                    out.append(d[i:i + 1])
                    i += 1
                    continue
                i += self.byte(d, i, c1, out)
            else:
                c1 = self.c1_at(d, i, prev_high if i == 0 else d[i - 1] >= 0x80)
                if c1 == -1:
                    self.carry = d[i:]
                    break
                i += self.byte(d, i, c1, out)
        return b"".join(out)

    @staticmethod
    def c1_at(d: bytes, i: int, prev_high: bool) -> int:
        """The C1 control starting at d[i] (0x80..0x9f), 0 if it is something else, -1 if undecided."""
        b = d[i]
        if b == 0xc2:
            return -1 if i + 1 >= len(d) else (d[i + 1] if 0x80 <= d[i + 1] <= 0x9f else 0)
        return b if 0x80 <= b <= 0x9f and not prev_high else 0

    def byte(self, d: bytes, i: int, c1: int, out: list) -> int:
        """Handle d[i] (a C1 control if c1 != 0) in the current state; returns how many bytes it took."""
        st, b = self.state, d[i]
        size = 2 if c1 and b == 0xc2 else 1
        raw = d[i:i + size]
        if b == 0x05:                                          # ENQ: never passed
            return 1
        if st == self.G:
            if b == 0x1b:
                self.state = self.ESC
            else:
                self.introduce(c1, raw, out)
            return size
        if st in (self.PASS, self.DROP, self.DECIDE, self.STR):
            return self.in_string(d, i, c1, size, raw, out)
        # ESC, ESC_I, CSI, CSI_DROP
        if b in (0x18, 0x1a):                                  # CAN, SUB cancel
            if st == self.CSI:
                out.append(self.prefix + self.buf)
            out.append(raw)
            self.state = self.G
            return 1
        if b == 0x1b:
            if st == self.CSI:
                out.append(self.prefix + self.buf)
            self.state = self.ESC
            return 1
        if c1:                                                 # a C1 control ends the sequence and acts
            if st == self.CSI:
                out.append(self.prefix + self.buf)
            self.state = self.G
            self.introduce(c1, raw, out)
            return size
        if b < 0x20:                                           # C0 acts at once; the sequence goes on
            out.append(raw)
            return 1
        if b == 0x7f:
            return 1
        if b >= 0x80:                                          # not valid inside a sequence
            if st == self.CSI:
                self.state = self.CSI_DROP
                return 1
            if st == self.CSI_DROP:
                return 1
            self.state = self.G
            out.append(raw)
            return size if size == 1 else 1
        if st == self.ESC:
            if b == 0x5b:
                self.state, self.prefix, self.buf = self.CSI, b"\x1b[", b""
            elif b == 0x5d:
                self.state, self.prefix, self.buf = self.DECIDE, b"\x1b]", b""
            elif b in (0x50, 0x58, 0x5e, 0x5f):                # DCS, SOS, PM, APC
                out.append(b"\x1b" + raw)
                self.state = self.STR
            elif b <= 0x2f:
                out.append(b"\x1b" + raw)
                self.state = self.ESC_I
            else:
                out.append(b"\x1b" + raw)
                self.state = self.G
            return 1
        if st == self.ESC_I:
            out.append(raw)
            if b >= 0x30:
                self.state = self.G
            return 1
        if st == self.CSI_DROP:
            if b >= 0x40:
                self.state = self.G
            return 1
        if b >= 0x40:                                          # CSI final byte
            if self.csi_allowed(self.buf, b):
                out.append(self.prefix + self.buf + raw)
            self.state, self.buf = self.G, b""
            return 1
        self.buf += raw
        if len(self.buf) > self.MAX_CSI:
            self.state, self.buf = self.CSI_DROP, b""
        return 1

    def introduce(self, c1: int, raw: bytes, out: list):
        """A C1 control seen in the ground state or ending a sequence."""
        if c1 == 0x9b:
            self.state, self.prefix, self.buf = self.CSI, raw, b""
        elif c1 == 0x9d:
            self.state, self.prefix, self.buf = self.DECIDE, raw, b""
        elif c1 in (0x90, 0x98, 0x9e, 0x9f):
            out.append(raw)
            self.state = self.STR
        else:
            out.append(raw)

    def in_string(self, d: bytes, i: int, c1: int, size: int, raw: bytes, out: list) -> int:
        st, b = self.state, d[i]
        if self.esc_seen:                                      # ESC was the last byte
            self.esc_seen = False
            if b == 0x5c:                                      # ESC \ is ST
                self.finish(b"\x1b\\", out)
                return 1
            self.finish(b"", out)                              # anything else: the string is over, a new sequence starts
            self.state = self.ESC
            return 0
        if st == self.DECIDE and not (b in (0x07, 0x18, 0x1a, 0x1b) or c1):
            self.buf += raw
            v = self.osc_verdict(self.buf, False)
            if v is None and len(self.buf) > self.MAX_DECIDE:
                v = "pass"
            if v == "pass":
                out.append(self.prefix + self.buf)
                self.state, self.buf = self.PASS, b""
            elif v == "drop":
                self.state, self.buf = self.DROP, b""
            return 1
        if b == 0x1b:
            self.esc_seen = True
            return 1
        if c1 in (0x9b, 0x9d, 0x90, 0x98, 0x9e, 0x9f):         # these start the next sequence
            self.finish(b"", out)
            self.introduce(c1, raw, out)
            return size
        self.finish(raw, out)                                  # BEL, CAN, SUB, ST, any other C1
        return size

    def finish(self, term: bytes, out: list):
        if self.state == self.DECIDE:
            if self.osc_verdict(self.buf, True) == "pass":
                out.append(self.prefix + self.buf)
                self.state = self.PASS
        if self.state in (self.PASS, self.STR):
            out.append(term)
        self.state, self.buf, self.esc_seen = self.G, b"", False


DA1_REPLY = re.compile(rb"\x1b\[\?[0-9;]*c")


def settle(fd_in: int, fd_out: int):
    """Before the terminal's input is flushed: send a device-attributes query and read until its reply (at most
    250 ms). Terminals answer in order, so by then every answer owed to the sandbox's earlier queries has arrived
    and the flush that follows removes all of them, instead of leaving them to be typed into the user's shell."""
    try:
        os.write(fd_out, b"\x1b[c")
    except OSError:
        return
    end, got = time.monotonic() + 0.25, b""
    while True:
        left = end - time.monotonic()
        try:
            if left <= 0 or not select.select([fd_in], [], [], left)[0]:
                return
            chunk = os.read(fd_in, 4096)
        except OSError:
            return
        got += chunk
        if not chunk or DA1_REPLY.search(got):
            return


# ---------------------------------------------------------------- terminal
class Terminal:
    """Puts our terminal in raw mode and restores it whatever happens."""

    def __init__(self):
        self.saved = termios.tcgetattr(0)
        self.alt = False
        self.tail = b""
        self.filter = OutputFilter()

    def raw(self): tty.setraw(0, termios.TCSADRAIN)

    def restore(self, reset=False):
        try:
            if reset or self.alt:
                os.write(1, TERM_RESET)
                self.alt = False
            settle(0, 1)
            termios.tcsetattr(0, termios.TCSAFLUSH, self.saved)
        except (OSError, termios.error):
            pass

    def out(self, data: bytes) -> bytes:
        """What the sandbox wrote, minus what the filter drops; also follows the alternate screen."""
        data = self.filter.feed(data)
        self.track(data)
        return data

    def track(self, data: bytes):
        buf = self.tail + data
        on, off = buf.rfind(b"\x1b[?1049h"), buf.rfind(b"\x1b[?1049l")
        if on != off:
            self.alt = on > off
        self.tail = buf[-7:]


def copy_size(dst: int):
    try:
        fcntl.ioctl(dst, termios.TIOCSWINSZ, fcntl.ioctl(1, termios.TIOCGWINSZ, b"\0" * 8))
    except OSError:
        pass


def write_all(fd: int, data: bytes) -> bool:
    while data:
        try:
            data = data[os.write(fd, data):]
        except BlockingIOError:
            select.select([], [fd], [], 1)
        except OSError:
            return False
    return True


# ---------------------------------------------------------------- the session
class Session:
    def __init__(self, project: Project, paths: Paths, s: Settings, roles: dict, get_key, argv: list[str]):
        self.project, self.paths, self.s, self.roles, self.get_key, self.argv = project, paths, s, roles, get_key, argv
        self.tty = os.isatty(0) and os.isatty(1)
        self.helpers: dict[str, subprocess.Popen] = {}
        self.runner = None
        self.bridge = None
        self.timing: list[tuple[str, float]] = []
        self.t0 = time.monotonic()

    def mark(self, what):
        self.timing.append((what, time.monotonic() - self.t0))

    def run(self) -> int:
        engine = engine_path()
        for tool in ("bwrap", "socat", "setpriv"):
            if not shutil.which(tool, path="/usr/bin:/bin"):
                raise UserError(f"{tool} is not installed; {NAME} never runs the agent without its sandbox", 3)
        self._dirs()
        self.sid, self.d, self.lock = register(self.paths, self.project)
        self.master = self.slave = self.pipe_r = self.pipe_w = None
        if self.tty:
            self.master, self.slave = os.openpty()
        elif os.isatty(1) or os.isatty(2):                      # a terminal, but not both ends: never hand it to the sandbox
            self.pipe_r, self.pipe_w = os.pipe2(os.O_CLOEXEC)
        self.note = self.project.dir(self.paths) / "placeholders.json"
        # forked before the key is read and before there are threads
        self.guardian = Guardian(self.d, 0 if self.tty else None, self.master or self.pipe_r, self.slave or self.pipe_w,
                                 lambda: remove_placeholders(self.project.root, self.note))
        wake_r, wake_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self.wake_r = wake_r
        old_wake = signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
        old = {sg: signal.signal(sg, lambda *_: None) for sg in
               (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT, signal.SIGWINCH, signal.SIGCHLD)}
        rc = 1
        try:
            key = self.get_key()
            self._start(engine, key)
            rc = self._loop(wake_r)
        finally:
            self._stop()
            signal.set_wakeup_fd(old_wake)
            for sg, h in old.items():
                signal.signal(sg, h)
            self.guardian.dismiss()
            shutil.rmtree(self.d, ignore_errors=True)
            os.close(self.lock)
        return rc

    def _dirs(self):
        pd = private_dir(self.project.dir(self.paths))
        for n in ("data", "state", "cache", "memory"):
            private_dir(pd / n)
        private_dir(self.paths.global_memory)
        private_dir(self.paths.ledger)
        private_dir(self.paths.logs)
        self.quarantine = private_dir(self.paths.quarantine(self.project.id))

    def _start(self, engine: Path, key: str):
        from .bridge import Bridge                        # after the guardian forked
        d, p, pid = self.d, self.paths, self.project.id
        info = d / "sandbox-info"
        info.touch(0o600)
        mnt = build_mount(d, self.s, p, self.roles, self.project)
        self.mark("config")
        log_a, log_b = rotate(p.logs / f"{pid}.approval.log"), rotate(p.logs / f"{pid}.broker.log")
        (d / "broker-state").mkdir(0o700)
        self.bridge = Bridge(d / "model.sock", self.s, p, self.sid, key)
        ap = spawn_helper([str(SANDBOX_DIR / "approval/approval-service.py"), "--dir", str(d / "approve"), "--session", self.sid,
                           "--sandbox-info", str(info), "--log", str(log_a), *self._notify_args()], log_a, p.home)
        self._helper("approval service", ap)
        br = spawn_helper([str(APP_ROOT / "launcher/broker.py"), "--sock", str(d / "broker.sock"), "--project", str(self.project.root),
                           "--session", self.sid, "--state-dir", str(d / "broker-state"), "--sandbox-info", str(info),
                           "--approval-sock", str(d / "approve/request.sock"), "--log", str(log_b)], log_b, p.home)
        self._helper("broker", br)
        wait_ready(ap, "approval service", log_a)
        wait_ready(br, "broker", log_b)
        self.bridge.health_check()
        self.feed = StatusFeed(d, self.sid, self.bridge.status_dir / "status.json")
        self.feed.update()
        self.mark("services")

        ours, theirs = socket.socketpair()
        self.ctl = ours
        ctl = fcntl.fcntl(theirs.fileno(), fcntl.F_DUPFD, 40)      # clear of the fds the runner uses itself
        (mnt / "launch.json").write_text(json.dumps({"argv": [str(engine), *self.argv], "tty": self.tty, "ctl": ctl,
                                                     "env": engine_env(self.project, p, self.sid, mnt, self.feed.dir)}))
        pd = self.project.dir(p)
        cmd = [str(RUNNER), "--project", str(self.project.root), "--quarantine", str(self.quarantine), "--info-file", str(info),
               "--bridge", str(d / "model.sock"), "--broker", str(d / "broker.sock"), "--shim", str(mnt / "shim"),
               "--ro", str(engine), "--ro", str(mnt), "--ro", str(self.feed.dir), "--ro", str(p.global_memory)]
        common = worktree_common_dir(self.project)
        if common:
            cmd += ["--ro", str(common)]
        for n in ("data", "state", "cache", "memory"):
            cmd += ["--rw", str(pd / n)]
        parsers = APP_ROOT / "assets/parsers"                       # syntax grammars: large, so mounted in place and linked
        if parsers.is_dir():
            (mnt / "bundle/parsers").symlink_to(parsers)
            cmd += ["--ro", str(parsers)]
        cmd += ["--", "/usr/bin/python3", "-I", str(mnt / "inner.py"), str(mnt / "launch.json")]
        env = {"PATH": "/usr/bin:/bin", "HOME": str(p.home), "OBL_BRIDGE_PORT": str(BRIDGE_PORT)}
        for k in ("USER", "LOGNAME", "TERM", "COLORTERM", "LANG", "TZ"):
            if os.environ.get(k):
                env[k] = os.environ[k]
        note_placeholders(self.project.root, self.note)
        stdio = {}
        if self.tty:
            slave = self.slave
            termios.tcsetattr(slave, termios.TCSANOW, termios.tcgetattr(0))
            copy_size(self.master)
            stdio = {"stdin": slave, "stdout": slave, "stderr": slave}
        else:                                       # a terminal that is only one end is never passed in: nothing to read from it,
            for name, fd in (("stdin", 0), ("stdout", 1), ("stderr", 2)):      # and output goes through a pipe we filter
                if os.isatty(fd):
                    stdio[name] = subprocess.DEVNULL if fd == 0 else self.pipe_w
        # Its own process group, but not a session leader: bash as a session leader would take the pty as its controlling
        # terminal, and inner.py couldn't hand it to the engine.
        self.runner = subprocess.Popen(cmd, env=env, cwd="/", pass_fds=(ctl,), process_group=0, **stdio)
        self.guardian.tell("proc", "runner", self.runner.pid)
        if self.tty:
            os.close(slave)
        if self.pipe_w is not None:
            os.close(self.pipe_w)
        os.close(ctl)
        theirs.close()
        self.mark("sandbox started")

    def _notify_args(self) -> list[str]:
        """The optional notice command from config.toml, passed on as JSON argv lists; never in tests."""
        out = []
        if not self.paths.test:
            for opt, argv in (("--notify", self.s.notify), ("--notify-resolved", self.s.notify_resolved)):
                if argv:
                    out += [opt, json.dumps(argv)]
        return out

    def _helper(self, name, p):
        self.helpers[name] = p
        self.guardian.tell("proc", name, p.pid)

    def _order(self, b: bytes):
        try:
            self.ctl.send(b)
        except OSError:
            pass

    def _loop(self, wake_r) -> int:
        term = Terminal() if self.tty else None
        master, ctl = self.master, self.ctl
        src = master if term else self.pipe_r              # where the sandbox's output comes from
        dst = 1 if self.tty or os.isatty(1) else 2         # and which real descriptor it is for
        flt = None if term else (OutputFilter() if src is not None else None)
        pending, first, ints = b"", True, 0
        ended_by, kill_at, killed = None, None, False
        dead: list[str] = []
        stdin_open = self.tty
        if src is not None:
            os.set_blocking(src, False)                  # shared with the guardian's copy
        if term:
            term.raw()

        def shut(sig):
            nonlocal ended_by, kill_at
            if ended_by is None:
                ended_by, kill_at = sig, time.monotonic() + STOP_GRACE
                self._order(b"T")

        def pump() -> bool:
            nonlocal first, src
            try:
                data = os.read(src, 65536)
            except BlockingIOError:
                return False
            except OSError:
                return False
            if not data:
                if not term:
                    src = None                            # every writer closed the pipe
                return False
            if first:
                first = False
                self.mark("first output")
            if not write_all(dst, term.out(data) if term else flt.feed(data)):
                shut(signal.SIGHUP)
            return True
        try:
            while self.runner.poll() is None:
                rl = [wake_r, ctl] + ([src] if src is not None else []) + ([0] if stdin_open and len(pending) < 1 << 16 else [])
                r, w, _ = select.select(rl, [master] if pending else [], [], 0.5)
                if wake_r in r:
                    for sg in os.read(wake_r, 256):
                        if sg == signal.SIGWINCH and term:
                            copy_size(master)
                        elif sg in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
                            shut(sg)
                        elif sg == signal.SIGINT:
                            ints += 1
                            self._order(b"I") if ints == 1 else shut(sg)
                if src is not None and src in r:
                    pump()
                if 0 in r:
                    try:
                        data = os.read(0, 65536)
                    except OSError:
                        data = b""
                    if data:
                        pending += data
                    else:
                        stdin_open = False
                        shut(signal.SIGHUP)
                if pending and w:
                    try:
                        pending = pending[os.write(master, pending):]
                    except BlockingIOError:
                        pass
                    except OSError:
                        pending = b""
                if ctl in r:
                    try:
                        msg = ctl.recv(64)
                    except OSError:
                        msg = b""
                    if b"S" in msg:
                        self.mark("engine started")
                    if b"Z" in msg and ended_by is None:
                        self._suspend(term)
                    elif not msg:
                        ctl_gone = ctl
                        ctl = wake_r                      # stop selecting a closed socket
                        ctl_gone.close()
                self.feed.update()
                for name, p in self.helpers.items():
                    if name not in dead and p.poll() is not None:
                        dead.append(name)
                if kill_at and not killed and time.monotonic() > kill_at:
                    killed = True
                    kill_sandbox(self.d, self.runner.pid)
                if kill_at and time.monotonic() > kill_at + SWEEP_WAIT:
                    os.killpg(self.runner.pid, signal.SIGKILL)
            if src is not None:
                while pump():
                    pass
        finally:
            if term:
                term.restore()
        for name in dead:
            say(f"the {name} stopped during the session; requests that needed it were refused (see {self.paths.logs})")
        rc = self.runner.returncode
        return 128 + ended_by if ended_by else (rc if rc >= 0 else 128 - rc)

    def _suspend(self, term):
        """The engine stopped itself (Ctrl+Z): give the terminal back and stop like any other job. The sandbox's host side
        keeps running, so its watcher never goes stale."""
        if term:
            while select.select([self.master], [], [], 0.05)[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    break
                write_all(1, term.out(data))
            alt = term.alt
            term.restore()
        old = signal.signal(signal.SIGTSTP, signal.SIG_DFL)
        os.kill(0, signal.SIGTSTP)                        # our whole job; returns when the shell continues us
        signal.signal(signal.SIGTSTP, old)
        if term:
            term.raw()
            term.alt = alt
            copy_size(self.master)
        self._order(b"C")

    def _interrupted(self) -> bool:
        try:
            got = os.read(self.wake_r, 256)
        except BlockingIOError:
            return False
        return any(b in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP) for b in got)

    def _stop(self):
        """Runs on every way out, also when _start failed half way."""
        if self.runner and self.runner.poll() is None:
            self._order(b"T")
            try:
                self.runner.wait(STOP_GRACE)
            except subprocess.TimeoutExpired:
                kill_sandbox(self.d, self.runner.pid)
                try:
                    self.runner.wait(SWEEP_WAIT)
                except subprocess.TimeoutExpired:
                    os.killpg(self.runner.pid, signal.SIGKILL)
                    self.runner.wait()
        if self.runner:
            remove_placeholders(self.project.root, self.note)
        if self.bridge:
            self.bridge.close(self._interrupted)
        for p in self.helpers.values():
            if p.poll() is None:
                p.terminate()
        for p in self.helpers.values():
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
