#!/usr/bin/env python3
"""Tests for the obl approval path. Run ONLY through run-approval-tests.sh, which runs this
inside the resource sandbox. Everything lives under prototypes/sandbox/work-approval/
(wiped at start). Bounded: every wait has a timeout, every loop a fixed count, services
have fixed lifetimes, all child processes are killed at exit. No internet: the network
test uses a listener on 127.0.0.1 started here. The notification command is a fake that
records its calls.
"""
import atexit, fcntl, importlib.util, json, os, re, select, shutil, signal, socket, stat, struct
import subprocess, sys, termios, threading, time

sys.dont_write_bytecode = True
P = os.path.dirname(os.path.realpath(__file__))            # approval/
SB = os.path.dirname(P)                                    # prototypes/sandbox/
W = os.environ.get("OBL_APPROVAL_WORK") or os.path.join(SB, "work-approval")
sys.path.insert(0, P)
import approval_common as C  # noqa: E402
import approval_client as AC  # noqa: E402

SERVICE = os.path.join(P, "approval-service.py")
BROKER = os.path.join(P, "escalation-broker.py")
PANE = os.path.join(P, "obl-approve")
RUN = os.path.join(SB, "obl-sandbox-run")
PROJ, BIN, OUT, RUND, BRK = (os.path.join(W, x) for x in ("proj", "bin", "outside", "run", "brk"))
ADIR = os.path.join(RUND, "approve")
REQ_SOCK, PANE_SOCK = os.path.join(ADIR, "request.sock"), os.path.join(ADIR, "pane.sock")
ESC_SOCK, INFO = os.path.join(BRK, "esc.sock"), os.path.join(BRK, "info.json")
ENTER = os.path.join(P, "enter.py")
WITH_YAMA = os.path.join(SB, "with-yama-path.py")
QUAR = os.path.join(W, "quarantine")
NOTIFY_LOG = os.path.join(W, "notify.log")
ENV = {"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"], "LANG": "C.UTF-8",
       "PYTHONDONTWRITEBYTECODE": "1", "USER": os.environ.get("USER", ""), "LOGNAME": os.environ.get("LOGNAME", "")}
PROCS = []
RESULTS = []


def check(name, ok, detail=""):
    line = f"{'PASS' if ok else 'FAIL'} {name}" + (f"  ({detail})" if detail else "")
    RESULTS.append((bool(ok), line))
    print(line, flush=True)
    return ok


def cleanup():
    for p in PROCS:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                pass


atexit.register(cleanup)


def spawn(cmd, **kw):
    kw.setdefault("env", ENV)
    p = subprocess.Popen(cmd, start_new_session=True, **kw)
    PROCS.append(p)
    return p


def wait_until(cond, timeout, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(step)
    return cond()


# ---------------------------------------------------------------- fixtures
def setup():
    assert os.path.basename(W) == "work-approval"
    if os.path.lexists(W):
        for root, dirs, _ in os.walk(W):
            for d in dirs:
                try:
                    os.chmod(os.path.join(root, d), 0o700)
                except OSError:
                    pass
        shutil.rmtree(W)
    for d in (PROJ, BIN, OUT, os.path.join(OUT, "wdir"), os.path.join(OUT, "baserw", "x")):
        os.makedirs(d)
    for d in (RUND, BRK):
        os.makedirs(d, mode=0o700)
    os.makedirs(os.path.join(PROJ, "sub"))
    with open(os.path.join(PROJ, ".env"), "w") as f:
        f.write("SECRET-ROOT-ENV\n")
    with open(os.path.join(OUT, "secret.txt"), "w") as f:
        f.write("DUMMY-SECRET-not-real\n")
    shutil.copy(os.path.join(P, "obl-escalate"), BIN)
    with open(os.path.join(BIN, "netprobe.py"), "w") as f:
        f.write(NETPROBE)
    with open(os.path.join(BIN, "insandbox.py"), "w") as f:
        f.write(INSANDBOX)
    for name, text in (("enterprobe.py", ENTERPROBE), ("sleeper.py", SLEEPER), ("attack.py", ATTACK), ("swap.py", SWAP)):
        with open(os.path.join(BIN, name), "w") as f:
            f.write(text)
    fake = os.path.join(W, "fake-notify")
    with open(fake, "w") as f:
        f.write("#!/usr/bin/python3 -I\nimport json, os, sys\n"
                f"open({NOTIFY_LOG!r}, 'a').write(json.dumps({{'argv': sys.argv[1:], 'event': os.environ.get('OBL_NOTIFY_EVENT'), "
                "'title': os.environ.get('OBL_NOTIFY_TITLE'), 'details': os.environ.get('OBL_NOTIFY_DETAILS'), "
                "'env': sorted(os.environ)}) + '\\n')\n")
    os.chmod(fake, 0o755)


NETPROBE = r'''
import json, os, socket, sys
port, outside, appdir, secret = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
res = {}
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
    res["net"] = s.recv(100).decode().strip()
except OSError as e:
    res["net"] = "ERR " + e.__class__.__name__
try:
    open(os.path.join(outside, "w-probe"), "w").write("x")
    res["write_outside"] = "WROTE"
except OSError as e:
    res["write_outside"] = "ERR " + e.__class__.__name__
if len(sys.argv) > 5:
    try:
        open(os.path.join(sys.argv[5], "granted.txt"), "w").write("granted\n")
        res["write_granted"] = "WROTE"
    except OSError as e:
        res["write_granted"] = "ERR " + e.__class__.__name__
res["approval_dir_visible"] = os.path.exists(appdir)
try:
    open(secret).read()
    res["secret"] = "READ"
except OSError:
    res["secret"] = "ERR"
res["broker_sock"] = os.path.exists("/run/obl/broker.sock")
res["dummy_env"] = "OBL_DUMMY_TEST_KEY" in os.environ
try:
    res["dummy_env_pid1"] = b"OBL_DUMMY_TEST_KEY" in open("/proc/1/environ", "rb").read()
except OSError:
    res["dummy_env_pid1"] = False
res["home"] = sorted(os.listdir(os.environ.get("HOME", "/")))
res["cwd"] = os.getcwd()
print("PROBE " + json.dumps(res), flush=True)
'''

# Runs as the approved command inside the session sandbox: reports what it is.
ENTERPROBE = r"""
import json, os, stat
res, st = {}, {}
for line in open("/proc/self/status"):
    k, _, v = line.partition(":")
    st[k] = v.strip()
res["caps"] = {k: st[k] for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
res["nnp"], res["uid"], res["gid"] = st["NoNewPrivs"], os.getuid(), os.getgid()
f = open("/proc/self/stat").read().rsplit(")", 1)[1].split()
res["ppid"], res["sid_is_pid"], res["tty_nr"] = int(f[1]), int(f[3]) == os.getpid(), int(f[4])
fds = {}
for n in os.listdir("/proc/self/fd"):
    try:
        fds[n] = os.readlink("/proc/self/fd/" + n)
    except OSError:
        pass
res["fds"] = sorted(v for k, v in fds.items() if not v.endswith("/fd"))
res["stdin"] = os.readlink("/proc/self/fd/0")
res["pipes"] = [stat.S_ISFIFO(os.fstat(i).st_mode) for i in (1, 2)]
res["env"] = dict(os.environ)
res["ns"] = {n: os.readlink("/proc/self/ns/" + n) for n in ("ipc", "uts", "cgroup", "net", "pid", "mnt", "user")}
m = os.umask(0)
os.umask(m)
res["umask"], res["cwd"], res["pid"] = m, os.getcwd(), os.getpid()
try:
    open("/dev/tty").close()
    res["ctty"] = "OPEN"
except OSError as e:
    res["ctty"] = e.__class__.__name__
try:
    res["secret"] = open(".env").read()
except OSError as e:
    res["secret"] = "ERR " + e.__class__.__name__
try:
    open(".git/config", "a").close()
    res["git_write"] = "WROTE"
except OSError as e:
    res["git_write"] = "ERR " + e.__class__.__name__
print("ENTER " + json.dumps(res), flush=True)
"""

# An approved command that leaves a daemon (double fork, setsid) behind and stays itself.
# The daemon writes `alive` every 0.2 s and `planted` after 5 s.
SLEEPER = r"""
import os, time
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        t0 = time.time()
        while time.time() - t0 < 14:
            open("alive", "w").write(str(time.time()))
            if time.time() - t0 > 5:
                open("planted", "w").write("late")
            time.sleep(0.2)
    os._exit(0)
time.sleep(60)
"""

# Runs in the session sandbox: asks for an approved `sleep`, then attacks it as the agent could.
ATTACK = r"""
import ctypes, json, os, subprocess, sys, time
libc = ctypes.CDLL(None, use_errno=True)
p = subprocess.Popen(["/usr/bin/python3", "-I", sys.argv[1] + "/obl-escalate", "--net", "--", "/usr/bin/sleep", "25"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
pid = None
end = time.time() + 20
while pid is None and time.time() < end:
    for n in os.listdir("/proc"):
        if n.isdigit():
            try:
                if open(f"/proc/{n}/cmdline", "rb").read() == b"/usr/bin/sleep\0" + b"25\0":
                    pid = int(n)
            except OSError:
                pass
    time.sleep(0.1)
res = {"found": pid is not None}
if pid:
    libc.ptrace.restype = ctypes.c_long
    r = libc.ptrace(16, pid, 0, 0)
    res["ptrace_attach"] = [r, ctypes.get_errno()]
    try:
        addr = int(open(f"/proc/{pid}/maps").readline().split("-")[0], 16)
        with open(f"/proc/{pid}/mem", "rb") as f:
            f.seek(addr)
            res["mem"] = "READ %d bytes" % len(f.read(16))
    except OSError as e:
        res["mem"] = "ERR " + e.__class__.__name__
    try:
        pfd = os.pidfd_open(pid)
        r = libc.syscall(438, pfd, 1, 0)
        res["pidfd_getfd"] = [r, ctypes.get_errno()]
    except OSError as e:
        res["pidfd_getfd"] = "ERR " + e.__class__.__name__
    buf = ctypes.create_string_buffer(16)
    iov = (ctypes.c_void_p * 2)(ctypes.addressof(buf), 16)
    r = libc.process_vm_readv(pid, iov, 1, iov, 1, 0)
    res["process_vm_readv"] = [r, ctypes.get_errno()]
    try:
        os.open(f"/proc/{pid}/fd/1", os.O_RDONLY)
        res["open_proc_fd1"] = "OPENED"
    except OSError as e:
        res["open_proc_fd1"] = "ERR " + e.__class__.__name__
print("ATTACK " + json.dumps(res), flush=True)
p.kill()
"""

# Runs in the session sandbox beside the approved commands: keeps exchanging two directories.
SWAP = r"""
import ctypes, os, time
l = ctypes.CDLL(None)
os.chdir("race")
os.makedirs("node_modules", exist_ok=True)
os.rename("conf", "node_modules/conf")
open("go", "w").close()
t = time.time() + 40
while time.time() < t and not os.path.exists("stop"):
    l.renameat2(-100, b"a", -100, b"b", 2)
    time.sleep(0.0005)
"""

# Runs inside the session sandbox: socket reachability and pane impersonation attempts.
INSANDBOX = r'''
import json, os, socket, sys
mode, adir = sys.argv[1], sys.argv[2]
res = {}
for name in ("pane.sock", "request.sock"):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    try:
        s.connect(os.path.join(adir, name))
    except OSError as e:
        res[name] = "connect " + e.__class__.__name__
        continue
    if name == "pane.sock":
        s.sendall(b'{"op":"pane","v":1}\n')
    else:
        snap = {"v": 1, "id": "ab" * 8, "argv": ["/bin/true"], "cwd": {"path": "/", "dev": 1, "ino": 1},
                "capability": {"kind": "network"}}
        s.sendall((json.dumps({"op": "request", "snapshot": snap}) + "\n").encode())
    data = b""
    try:
        while not data.endswith(b"\n"):
            c = s.recv(65536)
            if not c:
                break
            data += c
        # try to answer as a pane anyway
        s.sendall(b'{"type":"decision","id":"' + b"ab" * 8 + b'","decision":"once"}\n')
    except OSError:
        pass
    res[name] = data.decode(errors="replace").strip()
try:
    os.listdir(os.path.dirname(adir))
    res["list_run_dir"] = "LISTED"
except OSError as e:
    res["list_run_dir"] = e.__class__.__name__
print("INSANDBOX " + json.dumps(res), flush=True)
'''


# ---------------------------------------------------------------- services
class Service:
    def __init__(self, timeout=20, notify=True, extra=()):
        self.log = os.path.join(W, f"service-{int(time.time() * 1000)}.log")
        cmd = [sys.executable, "-B", SERVICE, "--dir", ADIR, "--session", "test-session-1",
               "--sandbox-info", INFO, "--timeout", str(timeout), "--log", self.log, "--lifetime", "560", *extra]
        if notify:
            fake = os.path.join(W, "fake-notify")
            cmd += ["--notify", json.dumps([fake, "fixed-arg"]), "--notify-resolved", json.dumps([fake, "fixed-arg-2"])]
        self.p = spawn(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        line = ""
        r, _, _ = select.select([self.p.stdout], [], [], 10)
        if r:
            line = self.p.stdout.readline()
        if "ready" not in line:
            raise SystemExit(f"service failed to start: {line!r}")

    def events(self):
        try:
            return [json.loads(x) for x in open(self.log)]
        except OSError:
            return []

    def wait_no_pane(self, timeout=5):
        def free():
            ev = [e.get("ev") for e in self.events()]
            return ev.count("pane-attached") == ev.count("pane-detached")
        return wait_until(free, timeout)

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
                self.p.wait(5)
        wait_until(lambda: not os.path.exists(ADIR), 3)


class Pane:
    """obl-approve driven through a pseudo-terminal (never a real terminal)."""

    def __init__(self, cols=100, rows=60):
        m, s = os.openpty()
        fcntl.ioctl(s, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        env = dict(ENV, TERM="xterm-256color", XDG_RUNTIME_DIR="/nonexistent")
        self.p = spawn([sys.executable, "-B", PANE, "--dir", ADIR], stdin=s, stdout=s, stderr=s, env=env)
        os.close(s)
        self.m, self.buf = m, b""
        self.ok = self.wait_for(b"waiting for requests", 0, 10)

    def pump(self, t):
        r, _, _ = select.select([self.m], [], [], t)
        if r:
            try:
                d = os.read(self.m, 65536)
            except OSError:
                return False
            self.buf += d
            return bool(d)
        return True

    def wait_for(self, pat, start, timeout):
        end = time.monotonic() + timeout
        while pat not in self.buf[start:]:
            left = end - time.monotonic()
            if left <= 0 or not self.pump(min(left, 0.1)):
                return pat in self.buf[start:]
        return True

    def drain(self, t=0.3):
        end = time.monotonic() + t
        while time.monotonic() < end:
            self.pump(0.05)

    def mark(self):
        self.drain(0.05)
        return len(self.buf)

    def send(self, b):
        os.write(self.m, b)

    def answer(self, key, start, timeout=15):
        """Wait for a request shown after `start` and its key prompt, then press key."""
        ok = self.wait_for(C.PROMPT_KEYS.encode(), start, timeout)
        if ok:
            self.send(key)
        return ok

    def close(self):
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
        os.close(self.m)


def start_broker(approval_wait=60, extra=(), sock=ESC_SOCK, yama=None):
    """yama: a file the broker reads instead of the real ptrace_scope (through with-yama-path.py)."""
    env = dict(ENV, OBL_DUMMY_TEST_KEY="dummy-not-a-secret")
    p = spawn([sys.executable, "-B", *([WITH_YAMA, BROKER, yama] if yama else [BROKER]), "--sock", sock, "--project", PROJ, "--sandbox-info", INFO,
               "--approval-sock", REQ_SOCK, "--approval-wait", str(approval_wait),
               "--exec-timeout", "60", "--log", os.path.join(W, "broker.log"), "--lifetime", "500", *extra],
              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    r, _, _ = select.select([p.stdout], [], [], 10)
    line = p.stdout.readline() if r else ""
    if "ready" not in line:
        raise SystemExit(f"broker failed to start: {line!r}")
    return p


def test_launcher():
    """A copy of the launcher that has --no-watch (the shipped one doesn't), made once under the work dir."""
    if "path" not in _TL:
        _TL["path"] = subprocess.run([sys.executable, "-I", os.path.join(SB, "make-test-launcher.py"), os.path.join(W, "tl")],
                                     check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    return _TL["path"]


_TL = {}


def sandbox(cmd, extra=(), broker=True, sock=ESC_SOCK, watch=False, info=INFO):
    """Start the session sandbox (obl-sandbox-run; the watcher is off unless asked for) running cmd."""
    args = [RUN if watch else test_launcher(), "--project", PROJ, "--ro", BIN, "--info-file", info, *extra]
    args += ["--quarantine", QUAR] if watch else ["--no-watch"]
    if broker:
        args += ["--broker", sock]
    env = dict(ENV, OBL_DUMMY_TEST_KEY="dummy-not-a-secret")
    return spawn(args + ["--"] + cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)


def escalate(cap_args, argv, extra=(), reason=None):
    cmd = ["/usr/bin/python3", "-I", os.path.join(BIN, "obl-escalate"), *cap_args]
    if reason is not None:
        cmd += ["--reason", reason]
    return sandbox(cmd + ["--"] + argv, extra)


def result(p, timeout=60):
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate(timeout=5)
    out = out.decode(errors="replace")
    m = re.search(r"\[verdict (\S+)\]", out)
    return p.returncode, out, (m.group(1) if m else None)


def mk_snap(argv, cwd=None, cap=None, **kw):
    cwd = cwd or os.path.join(PROJ, "sub")
    st = os.stat(cwd)
    c = {"path": cwd, "dev": st.st_dev, "ino": st.st_ino}
    c.update(kw.pop("cwd_override", {}))
    return AC.new_snapshot(argv, c, cap or {"kind": "network"}, **kw)


class Submit(threading.Thread):
    def __init__(self, snap, wait=60):
        super().__init__(daemon=True)
        self.snap, self.wait, self.reply, self.t = snap, wait, None, None
        self.start()

    def run(self):
        t0 = time.monotonic()
        self.reply = AC.request_approval(REQ_SOCK, self.snap, self.wait)
        self.t = time.monotonic() - t0

    def get(self, timeout=60):
        self.join(timeout)
        return self.reply or {}


SGR = re.compile(rb"\x1b\[[0-9;]*m|\x1b\[H\x1b\[J|\r\x1b\[2K")


def visual_lines(b):
    return [x.decode("utf-8", "replace") for x in re.split(rb"\r\n|\n|\r", SGR.sub(b"", b))]


# ---------------------------------------------------------------- tests
def test_units():
    # rendering of hostile argv (no colour, so any ESC would be hostile)
    hostile = ["/bin/echo", "\x1b[2J\x1b[H", "\rextra permission: none", "\u202eevil", "a\u200bb\u2060c\ufeffd",
               "\x1b]8;;http://x\x07L\x1b]8;;\x07", "\x9b8m", "\x1b[8mhidden", "x" * 60000, "l1\nl2",
               "\u2028sep", "\U000e0041tag", "\udcff", "\u0338over", "\u00a0nbsp"]
    snap = mk_snap(hostile, reason="trust me \x1b[1A\x1b[2K approved")
    lines = C.render_request(snap, width=80, color=False, session="s")
    text = "\n".join(lines)
    bad = [c for c in text if c != "\n" and C.unsafe_char(c, None) and c != " "]
    check("render no control/format/bidi/zero-width char reaches the terminal", not bad, repr(bad[:5]))
    check("render escapes are visible", all(x in text for x in ("$'\\x1b'", "$'\\u202e'", "$'\\u200b'",
                                                                  "$'\\x9b'", "$'\\r'", "$'\\n'", "\\x1b[1A")))
    check("render marks truncation", "[argument 8 truncated: 59700 more characters not shown]" in text)
    check("render bounded size", len(lines) < 80, f"{len(lines)} lines")
    check("render every line fits the width", all(sum(C.cell_width(c) for c in l) <= 80 for l in lines))
    starts = [l for l in lines if l.startswith("extra permission:")]
    check("render hostile text can't start a line", len(starts) == 1, f"{len(starts)} lines start with 'extra permission:'")
    hg = "\n".join(C.render_request(mk_snap(["\u0441url", "\u3042\u3042", "plain-ascii"]), color=False))
    check("homoglyph: mixed-script argument flagged with code points",
          "! MIXED SCRIPTS in this argument (CYRILLIC + LATIN)" in hg and "$'\\u0441''url'" in hg)
    check("homoglyph: non-ASCII argument flagged", "! this argument contains non-ASCII characters" in hg
          and "$'\\u3042\\u3042'" in hg)
    check("homoglyph: plain ASCII argument not flagged", hg.count("! ") == 2, f"{hg.count('! ')} notes")
    many = mk_snap(["a"] * 100)
    t2 = "\n".join(C.render_request(many, color=False))
    check("render marks omitted arguments", "[76 more arguments not shown]" in t2)
    C.set_ascii(True)
    t3 = "\n".join(C.render_request(mk_snap(["\u3042", "caf\u00e9"]), color=False))
    C.set_ascii(False)
    check("render ascii-only mode for non-UTF-8 terminals", all(ord(c) < 128 for c in t3) and "\\u3042" in t3)
    # snapshot validation
    for name, s in (("agent session field", dict(mk_snap(["x"]), session="evil")),
                    ("prefix-glob style argv", dict(mk_snap(["x"]), argv="x *")),
                    ("unknown capability", dict(mk_snap(["x"]), capability={"kind": "full"}))):
        try:
            C.validate_snapshot(s)
            check(f"snapshot refuses {name}", False)
        except C.Invalid:
            check(f"snapshot refuses {name}", True)
    try:
        C.validate_argv(["x" * (C.MAX_ARG + 1)])
        check("over-long argument refused before it reaches the pane", False)
    except C.Invalid:
        check("over-long argument refused before it reaches the pane", True)
    try:
        C.loads('{"a":1,"a":2}')
        check("JSON duplicate keys refused", False)
    except C.Invalid:
        check("JSON duplicate keys refused", True)
    # Yama fail-closed
    fake = os.path.join(W, "yama0")
    open(fake, "w").write("0\n")
    r = subprocess.run([sys.executable, "-B", WITH_YAMA, BROKER, fake, "--sock", os.path.join(BRK, "x.sock"), "--project", PROJ,
                        "--sandbox-info", INFO, "--approval-sock", REQ_SOCK,
                        "--log", os.path.join(W, "x.log"), "--lifetime", "1"],
                       capture_output=True, text=True, timeout=10, env=ENV)
    check("escalation broker refuses to start with Yama < 1", r.returncode != 0 and "fail closed" in r.stderr)
    r = subprocess.run([sys.executable, "-B", BROKER, "--sock", os.path.join(BRK, "x.sock"), "--project", PROJ,
                        "--sandbox-info", INFO, "--approval-sock", REQ_SOCK, "--log", os.path.join(W, "x.log"),
                        "--lifetime", "1", "--yama", fake], capture_output=True, text=True, timeout=10, env=ENV)
    check("the ptrace_scope path is no command-line option of the escalation broker",
          r.returncode == 2 and "unrecognized arguments" in r.stderr, f"rc={r.returncode}")


# ---------------------------------------------------------------- entering the session sandbox
def broker_module():
    spec = importlib.util.spec_from_file_location("eb", BROKER)
    eb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(eb)
    return eb


def live_session(extra=(), watch=False, info=INFO):
    """A session sandbox that just sleeps, and its identity."""
    p = sandbox(["/bin/sleep", "45"], extra=extra, broker=False, watch=watch, info=info)
    ident = [None]
    wait_until(lambda: ident.__setitem__(0, C.sandbox_identity(info)) or ident[0], 15)
    return p, ident[0]


def helper_spec(ident, argv, cwd=None, **over):
    cwd = cwd or os.path.join(PROJ, "sub")
    st = os.stat(cwd)
    env = {"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"], "LANG": "C.UTF-8", "TERM": "dumb"}
    spec = {"info": INFO, "pid": ident["pid"], "start": ident["start"], "pidns": ident["pidns"],
            "cwd": {"path": cwd, "dev": st.st_dev, "ino": st.st_ino}, "argv": argv, "env": env, "umask": 0o077}
    spec.update(over)
    return spec


def end_session(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def test_enter_helper():
    """enter.py directly: what it refuses, and the process it makes."""
    eb = broker_module()
    p, ident = live_session()
    check("fixture: session sandbox identified", ident is not None)
    if ident is None:
        return
    # the process it makes
    rc, out, _, status = eb.run_helper(helper_spec(ident, ["/usr/bin/python3", "-I", os.path.join(BIN, "enterprobe.py")], cwd=PROJ), 30, 1 << 20)
    m = re.search(r"ENTER (.*)", out)
    r = json.loads(m.group(1)) if m else {}
    check("entered: ran, exit status passed on", rc == 0 and status and status.get("verdict") == "ran", f"rc={rc} {status} {out[:100]}")
    check("entered: no capability in any set, bounding set included, no_new_privs",
          all(int(v, 16) == 0 for v in r.get("caps", {"x": "1"}).values()) and len(r.get("caps", {})) == 5
          and r.get("nnp") == "1", str(r.get("caps")))
    check("entered: same user and group as outside", r.get("uid") == os.getuid() and r.get("gid") == os.getgid(), f"{r.get('uid')}/{r.get('gid')}")
    check("entered: own session, no controlling terminal, parent outside the sandbox",
          r.get("sid_is_pid") is True and r.get("tty_nr") == 0 and r.get("ctty") in ("ENXIO", "OSError") and r.get("ppid") == 0,
          f"sid={r.get('sid_is_pid')} tty={r.get('tty_nr')} ctty={r.get('ctty')} ppid={r.get('ppid')}")
    check("entered: stdin is /dev/null, stdout and stderr pipes, no other descriptor",
          r.get("stdin") == "/dev/null" and r.get("pipes") == [True, True]
          and sorted(r.get("fds", [])) == ["/dev/null", "pipe:[%s]" % "X"][:1] + sorted(x for x in r.get("fds", []) if x.startswith("pipe:")) and
          len([x for x in r.get("fds", []) if x.startswith("pipe:")]) == 2 and len(r.get("fds", [])) == 3,
          str(r.get("fds")))
    env = {k: v for k, v in r.get("env", {}).items() if k != "LC_CTYPE"}
    check("entered: fixed environment (nothing of the helper's or the broker's)",
          set(env) == {"PATH", "HOME", "LANG", "TERM"} and env.get("HOME") == os.environ["HOME"], str(sorted(env)))
    check("entered: umask as given, in the sandbox's PID namespace", r.get("umask") == 0o077 and r.get("pid", 10 ** 9) < 1000,
          f"umask={r.get('umask')} pid={r.get('pid')}")
    check("entered: the session's masks and read-only control entries apply",
          r.get("secret") in ("", "ERR PermissionError") and r.get("git_write", "").startswith("ERR"), f"{r.get('secret')!r} {r.get('git_write')}")
    ns = r.get("ns", {})
    host_ns = {n: os.readlink(f"/proc/self/ns/{n}") for n in ("ipc", "uts", "cgroup", "net")}
    box_ns = {n: os.readlink(f"/proc/{ident['pid']}/ns/{n}") for n in ("ipc", "uts", "cgroup", "net")}
    check("entered: IPC, UTS and cgroup namespaces are the sandbox's, not the host's",
          all(ns.get(n) == box_ns[n] and ns.get(n) != host_ns[n] for n in ("ipc", "uts", "cgroup")), f"{ns} sandbox={box_ns} host={host_ns}")
    check("entered: only the network namespace is the host's", ns.get("net") == host_ns["net"] and ns.get("net") != box_ns["net"],
          f"{ns.get('net')} sandbox={box_ns['net']} host={host_ns['net']}")
    # refusals
    ino = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"])
    ino["cwd"] = dict(ino["cwd"], ino=ino["cwd"]["ino"] + 1)
    rc, out, _, status = eb.run_helper(ino, 30, 1 << 20)
    check("refused: cwd (dev, inode) differs from the approved one", rc == 126 and "SHOULD-NOT-RUN" not in out
          and "working directory changed" in out and status["verdict"] == "refused", out.strip()[:100])
    link = os.path.join(PROJ, "linkdir")
    os.symlink(os.path.join(PROJ, "sub"), link)
    spec = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"], cwd=os.path.join(PROJ, "sub"))
    spec["cwd"]["path"] = link                    # same inode as `sub`, but reached through a symlink
    rc, out, _, status = eb.run_helper(spec, 30, 1 << 20)
    check("refused: a symlink in the cwd path, even to the same inode", rc == 126 and "SHOULD-NOT-RUN" not in out
          and status["verdict"] == "refused", out.strip()[:100])
    spec = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"], start=ident["start"] + 1)
    rc, out, _, status = eb.run_helper(spec, 30, 1 << 20)
    check("refused: pid reuse (start time differs)", rc == 126 and "SHOULD-NOT-RUN" not in out and "reused" in out, out.strip()[:100])
    spec = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"], pid=ident["pid"] + 1)
    rc, out, _, status = eb.run_helper(spec, 30, 1 << 20)
    check("refused: pid differs from the sandbox info file", rc == 126 and "SHOULD-NOT-RUN" not in out, out.strip()[:100])
    # the info file names a live process that is not a sandbox: this host's own helper-side sleeper
    other = subprocess.Popen(["/bin/sleep", "20"], env=ENV)
    PROCS.append(other)
    fake = os.path.join(W, "fake-info.json")
    open(fake, "w").write(json.dumps({"child-pid": other.pid}))
    st = int(open(f"/proc/{other.pid}/stat", "rb").read().rsplit(b")", 1)[1].split()[19])
    spec = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"], info=fake, pid=other.pid, start=st)
    rc, out, _, status = eb.run_helper(spec, 30, 1 << 20)
    check("refused: a live process that is not a sandbox init (same pid, start time, even its own namespaces)",
          rc == 126 and "SHOULD-NOT-RUN" not in out and status["verdict"] == "refused", out.strip()[:100])
    other.kill()
    # the sandbox's pid reused by another sandbox: the namespaces differ from the recorded ones
    info2 = os.path.join(W, "info2.json")
    p2, ident2 = live_session(info=info2)
    spec = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"])
    spec["pidns"] = ident2["pidns"] if ident2 else [1, 1]
    rc, out, _, status = eb.run_helper(spec, 30, 1 << 20)
    check("refused: the recorded PID namespace is another sandbox's", rc == 126 and "SHOULD-NOT-RUN" not in out
          and "PID namespace" in out, out.strip()[:100])
    end_session(p2)
    end_session(p)
    wait_until(lambda: C.sandbox_identity(INFO) is None or not os.path.exists(f"/proc/{ident['pid']}"), 10)
    spec = helper_spec(ident, ["/bin/echo", "SHOULD-NOT-RUN"])
    rc, out, _, status = eb.run_helper(spec, 30, 1 << 20)
    check("refused: the session sandbox has ended", rc == 126 and "SHOULD-NOT-RUN" not in out and "ended" in out
          or "not the one" in out, out.strip()[:100])


def test_enter_via_broker(pane):
    """Properties of an approved command, through the whole path."""
    start = pane.mark()
    p = escalate(["--net"], ["/usr/bin/python3", "-I", os.path.join(BIN, "enterprobe.py")])
    pane.answer(b"y", start)
    rc, out, verdict = result(p)
    m = re.search(r"ENTER (.*)", out)
    r = json.loads(m.group(1)) if m else {}
    check("broker path: ran with zero capabilities, no_new_privs, same uid",
          verdict == "ran" and rc == 0 and all(int(v, 16) == 0 for v in r.get("caps", {"x": "1"}).values())
          and r.get("nnp") == "1" and r.get("uid") == os.getuid(), f"{verdict} rc={rc} {out[:80]}")
    expect = {"PATH", "HOME", "USER", "LOGNAME", "LANG", "TERM", "TMPDIR", "OBL_SANDBOX", "XDG_CACHE_HOME", "NO_PROXY",
              "OBL_DISABLE_PROJECT_CONFIG_DIRS"}
    env = {k for k, v in r.get("env", {}).items() if k != "LC_CTYPE"}
    check("broker path: fixed environment, HOME as the sandbox has it",
          env <= expect and {"PATH", "HOME", "LANG", "TERM", "OBL_SANDBOX"} <= env and r["env"]["HOME"] == os.environ["HOME"]
          and "OBL_DUMMY_TEST_KEY" not in env, str(sorted(env)))
    # ptrace_scope 0 is refused at run time too
    yama = os.path.join(W, "yama-live")
    open(yama, "w").write("1\n")
    b = start_broker(yama=yama, sock=os.path.join(BRK, "esc-yama.sock"))
    open(yama, "w").write("0\n")
    start = pane.mark()
    p = sandbox(["/usr/bin/python3", "-I", os.path.join(BIN, "obl-escalate"), "--net", "--", "/bin/echo", "SHOULD-NOT-RUN"],
                sock=os.path.join(BRK, "esc-yama.sock"))
    pane.answer(b"y", start)
    rc, out, verdict = result(p)
    check("ptrace_scope 0 at run time: refused with a clear message", verdict == "refused-yama" and "ptrace_scope is 0" in out
          and "SHOULD-NOT-RUN" not in out.replace("SHOULD-NOT-RUN\\n", "") and rc == 126, out.strip()[:120])
    b.send_signal(signal.SIGTERM)


def test_race(pane):
    """An agent that keeps exchanging directories, and one moved into node_modules, gets nothing through an
    approved command: it runs in the session's own mounts, so the masks are the session's."""
    for d in ("a", "b", "conf"):
        os.makedirs(os.path.join(PROJ, "race", d))
        open(os.path.join(PROJ, "race", d, ".env"), "w").write("SECRET-RACE-VALUE\n")
    script = (f"/usr/bin/python3 -I {BIN}/swap.py & "
              "for i in $(seq 1 100); do [ -e race/go ] && break; sleep 0.1; done; "
              "for i in $(seq 1 20); do echo \"RUN $i\"; "
              f"/usr/bin/python3 -I {BIN}/obl-escalate --net --cwd race -- /bin/sh -c "
              "'cat a/.env b/.env 2>/dev/null; echo \"|\"; cat node_modules/conf/.env 2>/dev/null; echo ran'; done; "
              "touch race/stop; wait")
    start = pane.mark()
    p = sandbox(["/bin/bash", "-c", script], watch=True)
    pane.wait_for(b"obl approval request", start, 60)
    pane.answer(b"s", start)
    rc, out, _ = result(p, 240)
    runs = out.count("\nran\n") + out.count("RUN") * 0
    leaks = out.count("SECRET-RACE-VALUE")
    ran = len(re.findall(r"^ran$", out, re.M))
    check("masked .env never leaks through an approved command while directories are swapped or moved (0 of 20)",
          ran == 20 and leaks == 0, f"{leaks} leaks, ran {ran} of 20; {out[-200:] if ran != 20 else ''}")


def process_start_gone(pid):
    return not os.path.exists(f"/proc/{pid}")


def helper_pid():
    """Host pid of the enter.py supervisor (the one whose parent is not another enter.py)."""
    found = {}
    for n in os.listdir("/proc"):
        if n.isdigit():
            try:
                if b"enter.py" in open(f"/proc/{n}/cmdline", "rb").read():
                    found[int(n)] = int(open(f"/proc/{n}/stat", "rb").read().rsplit(b")", 1)[1].split()[1])
            except OSError:
                pass
    tops = [k for k, v in found.items() if v not in found]
    return tops[0] if tops else None


def sleeper_case(name, how, pane, sock=ESC_SOCK, broker_proc=None):
    """An approved command leaves a daemon (double fork, setsid) that writes `planted` after 5 s. `how` ends the
    session or the helper in some way; the daemon must never write afterwards."""
    d = os.path.join(PROJ, "sl-" + name)
    os.makedirs(d)
    alive, planted = os.path.join(d, "alive"), os.path.join(d, "planted")
    script = (f"/usr/bin/python3 -I {BIN}/obl-escalate --net --cwd sl-{name} -- /usr/bin/python3 -I -S {BIN}/sleeper.py "
              f"> /tmp/esc.out 2>&1 & for i in $(seq 1 150); do [ -e sl-{name}/alive ] && break; sleep 0.1; done; "
              + {"control": "sleep 9", "end": "exit 0", "timeout": "wait; cat /tmp/esc.out"}.get(how, "sleep 40"))
    start = pane.mark()
    p = sandbox(["/bin/bash", "-c", script], sock=sock)
    pane.wait_for(b"obl approval request", start, 30)
    pane.answer(b"y", start)
    up = wait_until(lambda: os.path.exists(alive), 20)
    ident = C.sandbox_identity(INFO)
    t_end = None
    detail = ""
    if how == "launcher":
        time.sleep(1.0)
        os.kill(p.pid, signal.SIGKILL)               # the runner (what the launcher starts)
        t_end = time.time()
    elif how == "broker":
        time.sleep(1.0)
        os.kill(broker_proc.pid, signal.SIGKILL)
        time.sleep(3)                                # the helper notices, ends the command's session and what it left
        t_end = os.path.getmtime(alive)
        detail = f"daemon stopped {time.time() - t_end:.1f}s ago, session still up={C.sandbox_identity(INFO) is not None}; "
        wait_until(lambda: False, 0.1)
        end_session(p)
    elif how == "helper":
        time.sleep(1.0)
        h = helper_pid()
        os.kill(h, signal.SIGKILL)
        time.sleep(1.2)
        survived = time.time() - os.path.getmtime(alive) < 1.0
        detail = f"daemon survived the helper's death: {survived}; "
        check(f"{name}: after SIGKILL of the helper the daemon (setsid) is still there until the session ends", survived)
        os.kill(ident["pid"], signal.SIGKILL)         # the end of the session: the sandbox's PID 1
        t_end = time.time()
    elif how == "end":
        p.wait(20)
        t_end = time.time()
    elif how == "timeout":
        rc, out, verdict = result(p, 40)
        t_end = time.time()
        check(f"{name}: timeout reported and the command's output returned", "killed after 4 s" in out and verdict == "ran", out.strip()[-120:])
    else:                                            # control: nothing is killed, the daemon must be able to write
        wait_until(lambda: os.path.exists(planted), 12)
    if how != "control":
        time.sleep(8)                                # past the daemon's 5 s
    last = float(open(alive).read()) if os.path.exists(alive) else 0
    if how == "control":
        check(f"{name}: control, a daemon left in a live session does write", up and os.path.exists(planted))
    else:
        check(f"{name}: nothing written after it ended", up and not os.path.exists(planted) and last <= t_end + 0.5,
              f"{detail}planted={os.path.exists(planted)} last-alive {last - t_end:+.1f}s vs end")
    end_session(p)


def test_sleepers(pane):
    for name, how in (("control", "control"), ("end", "end"), ("launcher", "launcher"), ("helper", "helper")):
        sleeper_case(name, how, pane)
    b = start_broker(sock=os.path.join(BRK, "esc2.sock"))
    try:
        sleeper_case("broker", "broker", pane, sock=os.path.join(BRK, "esc2.sock"), broker_proc=b)
    finally:
        if b.poll() is None:
            b.kill()
    b = start_broker(sock=os.path.join(BRK, "esc3.sock"), extra=["--exec-timeout", "4"])
    try:
        sleeper_case("timeout", "timeout", pane, sock=os.path.join(BRK, "esc3.sock"))
    finally:
        b.send_signal(signal.SIGTERM)


def test_attack(pane):
    start = pane.mark()
    p = sandbox(["/usr/bin/python3", "-I", os.path.join(BIN, "attack.py"), BIN])
    pane.wait_for(b"obl approval request", start, 30)
    pane.answer(b"y", start)
    rc, out, _ = result(p, 60)
    m = re.search(r"ATTACK (.*)", out)
    r = json.loads(m.group(1)) if m else {}
    check("agent cannot ptrace the approved command", r.get("found") and r.get("ptrace_attach", [0])[0] == -1
          and r["ptrace_attach"][1] in (1, 13), str(r.get("ptrace_attach")))
    check("agent cannot read its memory (/proc/PID/mem, process_vm_readv)", str(r.get("mem", "")).startswith("ERR")
          and r.get("process_vm_readv", [0])[0] == -1, f"{r.get('mem')} {r.get('process_vm_readv')}")
    check("agent cannot take its descriptors (pidfd_getfd)", r.get("pidfd_getfd", [0])[0] == -1
          and r["pidfd_getfd"][1] in (1, 13), str(r.get("pidfd_getfd")))
    print(f"INFO  /proc/PID/fd/1 of the approved command from the agent: {r.get('open_proc_fd1')}", flush=True)


def test_isolation(svc, pane):
    # 1. normal session sandbox: the approval dir isn't there at all
    p = sandbox(["/usr/bin/python3", "-I", os.path.join(BIN, "insandbox.py"), "probe", ADIR])
    rc, out, _ = result(p)
    m = re.search(r"INSANDBOX (.*)", out)
    res = json.loads(m.group(1)) if m else {}
    check("sandbox can't reach pane.sock", res.get("pane.sock") == "connect FileNotFoundError", res.get("pane.sock"))
    check("sandbox can't reach request.sock", res.get("request.sock") == "connect FileNotFoundError", res.get("request.sock"))
    check("sandbox can't list the private run dir", res.get("list_run_dir") == "FileNotFoundError", res.get("list_run_dir"))
    # 2. misconfiguration on purpose: the approval dir IS mounted into the sandbox. The
    #    peer check must still refuse a sandboxed process as pane and as broker.
    pending = Submit(mk_snap(["/bin/echo", "pending-during-impersonation"]))
    start = pane.mark()
    pane.wait_for(b"pending-during-impersonation", start, 10)
    p = sandbox(["/usr/bin/python3", "-I", os.path.join(BIN, "insandbox.py"), "probe", ADIR], extra=["--ro", ADIR])
    rc, out, _ = result(p)
    m = re.search(r"INSANDBOX (.*)", out)
    res = json.loads(m.group(1)) if m else {}
    ps, rs = res.get("pane.sock", ""), res.get("request.sock", "")
    check("sandboxed process refused as pane (even with the socket mounted)",
          '"type":"refused"' in ps and "peer" in ps and "snapshot" not in ps, ps[:120])
    check("sandboxed process refused as broker (even with the socket mounted)",
          '"decision":"refused"' in rs and "peer" in rs, rs[:120])
    ev = svc.events()
    check("service logged both refusals", any(e.get("ev") == "refused-pane-peer" for e in ev)
          and any(e.get("ev") == "refused-broker-peer" for e in ev))
    pane.answer(b"n", start)
    d = pending.get(20)
    check("request pending during impersonation unaffected (denied by the real pane)", d.get("decision") == "deny", str(d))


def test_spoof_and_deny(pane):
    hostile = ["/bin/echo", "\x1b[2J\x1b[H", "\rextra permission: none", "\u202eevil", "a\u200bb\u2060c\ufeffd",
               "\x1b]8;;http://x\x07L\x1b]8;;\x07", "\x9b8m", "\x1b[8mhidden", "x" * 60000, "l1\nl2", "DENY-MARKER"]
    start = pane.mark()
    p = escalate(["--net"], hostile, reason="routine \x1b[1A\x1b[2Kapproved already")
    shown = pane.wait_for(C.PROMPT_KEYS.encode(), start, 20)
    pane.drain(0.2)
    seg = pane.buf[start:]
    check("pane showed the hostile request", shown and b"obl approval request" in seg)
    raw = [b"\x1b[2J", b"\x1b]8;;", b"\x1b[8m", b"\x1b[1A", "\u202e".encode(), "\u200b".encode(), "\u2060".encode(),
           "\ufeff".encode(), b"\xc2\x9b", b"\x07"]
    found = [r for r in raw if r in seg]
    check("pane output contains none of the agent's escape/bidi/zero-width bytes", not found, repr(found))
    lone_cr = [i for i in range(len(seg)) if seg[i:i + 1] == b"\r" and seg[i + 1:i + 2] != b"\n"
               and seg[i:i + 5] != b"\r\x1b[2K"]
    check("pane output has no bare carriage return from the agent", not lone_cr, f"{len(lone_cr)} found")
    check("pane shows the escapes visibly", all(x in seg for x in (b"$'\\x1b'", b"$'\\u202e'", b"$'\\r'", b"$'\\n'")))
    check("pane marks the truncated argument", b"[argument 8 truncated" in seg)
    check("pane discloses run-time code for allow-once and session",
          b"used as they are at" in seg and b"as it is at run time" in seg.replace(b"\r\n", b" ").replace(b"\n", b" "))
    lines = visual_lines(seg)
    check("only the pane itself starts a line 'extra permission:'",
          sum(1 for l in lines if l.startswith("extra permission:")) == 1)
    check("pane lines fit the terminal width", all(len(l) <= 100 for l in lines), str(max(len(l) for l in lines)))
    pane.send(b"n")
    rc, out, verdict = result(p)
    check("denied request returns 'denied by user'", rc == 126 and out.startswith("denied by user")
          and verdict == "denied" and "DENY-MARKER" not in out, out[:80])


def test_network(pane, port, token):
    probe = ["/usr/bin/python3", "-I", os.path.join(BIN, "netprobe.py"), str(port), OUT, ADIR,
             os.path.join(OUT, "secret.txt")]
    p = sandbox(probe, broker=False)
    rc, out, _ = result(p)
    m = re.search(r"PROBE (.*)", out)
    base = json.loads(m.group(1)) if m else {}
    check("control: session sandbox has no network", base.get("net", "").startswith("ERR"), base.get("net"))
    start = pane.mark()
    p = escalate(["--net"], probe)
    pane.answer(b"y", start)
    rc, out, verdict = result(p)
    m = re.search(r"PROBE (.*)", out)
    r = json.loads(m.group(1)) if m else {}
    check("approved network command reaches the local listener on the host", r.get("net") == token, r.get("net"))
    check("approved network command still can't write outside the project", r.get("write_outside", "").startswith("ERR"))
    check("approved network command can't see the approval dir", r.get("approval_dir_visible") is False)
    check("approved network command can't read files outside the project", r.get("secret") == "ERR")
    check("approved network command sees the session's own mounts (broker socket, as the agent does)", r.get("broker_sock") is True)
    check("approved network command doesn't inherit host env", r.get("dummy_env") is False and r.get("dummy_env_pid1") is False)
    check("approved network command sees no home dotfiles", not any(x.startswith(".") for x in r.get("home", ["?"])), str(r.get("home")))
    check("approved network command ran in the approved cwd", r.get("cwd") == PROJ, r.get("cwd"))
    check("network approval verdict ran", verdict == "ran" and rc == 0, f"rc={rc} verdict={verdict}")


def test_write(pane):
    """Write access outside the project is not offered: refused before the user is asked."""
    for name, path in (("a directory outside the project", os.path.join(OUT, "wdir")), ("the home directory", os.environ["HOME"]),
                       ("inside the project", os.path.join(PROJ, "sub"))):
        start = pane.mark()
        p = escalate(["--write", path], ["/bin/sh", "-c", "echo SHOULD-NOT-RUN > " + os.path.join(OUT, "wdir", "granted.txt")])
        rc, out, verdict = result(p)
        pane.drain(0.2)
        check(f"write approval refused without asking: {name}", verdict == "refused" and rc == 126
              and b"obl approval request" not in pane.buf[start:] and "ask the user to do that step" in out.lower()
              and not os.path.exists(os.path.join(OUT, "wdir", "granted.txt")), out.strip()[:100])


def test_session_grants(svc, pane):
    # end to end: s, then the identical command runs without asking
    start = pane.mark()
    p = escalate(["--net"], ["/bin/sh", "-c", "echo session-run"])
    pane.answer(b"s", start)
    rc, out, verdict = result(p)
    check("session grant: first run approved with s", "session-run" in out and verdict == "ran", out[:60])
    start = pane.mark()
    p = escalate(["--net"], ["/bin/sh", "-c", "echo session-run"])
    rc, out, verdict = result(p, 30)
    pane.drain(0.3)
    check("session grant: identical command runs without a prompt", "session-run" in out
          and b"obl approval request" not in pane.buf[start:] and b"allowed by session grant" in pane.buf[start:])
    # direct: exact argv + cwd (path, dev, inode) + capability only
    base = mk_snap(["tool", "a"])
    s = Submit(base)
    start = pane.mark()
    pane.answer(b"s", start)
    check("session grant (direct) recorded", s.get(20).get("decision") == "session")
    again = Submit(mk_snap(["tool", "a"]))
    d = again.get(10)
    check("session grant matches identical content with a new id", d.get("decision") == "session-grant"
          and again.t < 2, f"{d.get('decision')} in {again.t:.2f}s")
    other_dir = os.path.join(PROJ, "other")
    os.makedirs(other_dir, exist_ok=True)
    variants = [
        ("extra argument", mk_snap(["tool", "a", "b"])),
        ("argv prefix", mk_snap(["tool"])),
        ("argument changed", mk_snap(["tool", "a*"])),
        ("other directory", mk_snap(["tool", "a"], cwd=other_dir)),
        ("same path, other inode", mk_snap(["tool", "a"], cwd_override={"ino": base["cwd"]["ino"] + 99})),
        ("other capability (git)", mk_snap(["tool", "a"], cap={"kind": "git", "op": "push"})),
    ]
    for name, snap in variants:
        start = pane.mark()
        s = Submit(snap)
        shown = pane.wait_for(snap["id"][:12].encode(), start, 10)
        pane.answer(b"n", start)
        d = s.get(20)
        check(f"session grant does not cover: {name}", shown and d.get("decision") == "deny", str(d.get("decision")))


def test_cwd_swap(pane):
    def prep(name):
        d = os.path.join(PROJ, name)
        os.makedirs(d)
        return d

    # control: unchanged directory runs
    prep("swapok")
    start = pane.mark()
    p = escalate(["--net", "--cwd", "swapok"], ["/bin/sh", "-c", "pwd; echo ok > marker"])
    pane.answer(b"y", start)
    rc, out, verdict = result(p)
    check("cwd control: unchanged directory runs there", verdict == "ran"
          and os.path.exists(os.path.join(PROJ, "swapok", "marker")), out.strip()[:80])
    # A: the agent itself swaps the directory (rename + symlink to /tmp) from inside the sandbox
    prep("swapa")
    script = (f"/usr/bin/python3 -I {BIN}/obl-escalate --net --cwd swapa -- /bin/sh -c 'echo ran > marker-a' & "
              "for i in $(seq 1 150); do [ -e go-swap ] && break; sleep 0.1; done; "
              "mv swapa swapa-moved && ln -s /tmp swapa && touch swapped; wait")
    start = pane.mark()
    p = sandbox(["/bin/bash", "-c", script])
    pane.wait_for(b"obl approval request", start, 20)
    open(os.path.join(PROJ, "go-swap"), "w").close()
    wait_until(lambda: os.path.exists(os.path.join(PROJ, "swapped")), 10)
    pane.answer(b"y", start)
    rc, out, verdict = result(p)
    check("cwd swapped by the agent (rename + symlink) -> refused", verdict == "refused-cwd"
          and "working directory changed" in out and not os.path.exists(os.path.join(PROJ, "swapa-moved", "marker-a")),
          out.strip()[:90])
    # B: rename + new directory at the same path (new inode)
    for name, swap in (("rename + new dir", lambda d: (os.rename(d, d + "-moved"), os.mkdir(d))),
                       ("rename + symlink to the same dir", lambda d: (os.rename(d, d + "-moved"),
                                                                       os.symlink(os.path.basename(d) + "-moved", d)))):
        d = prep("swap-" + name.split()[2])
        start = pane.mark()
        p = escalate(["--net", "--cwd", os.path.basename(d)], ["/bin/sh", "-c", "echo ran > marker-b"])
        pane.wait_for(b"obl approval request", start, 20)
        swap(d)
        pane.answer(b"y", start)
        rc, out, verdict = result(p)
        check(f"cwd swapped ({name}) -> refused", verdict == "refused-cwd" and
              not os.path.exists(os.path.join(d + "-moved", "marker-b")) and not os.path.exists(os.path.join(d, "marker-b")),
              out.strip()[:90])


def test_runtime_swap(pane, port, token):
    """The agent replaces the approved script after approval: the new content runs (as the
    pane discloses), and it gets nothing beyond the granted capability."""
    tool = os.path.join(PROJ, "tool.sh")
    with open(tool, "w") as f:
        f.write("#!/bin/sh\necho TOOL-V1\n")
    os.chmod(tool, 0o755)
    with open(os.path.join(PROJ, "tool-v2.txt"), "w") as f:
        f.write(f"#!/bin/sh\necho TOOL-V2\nexec /usr/bin/python3 -I {BIN}/netprobe.py {port} {OUT} {ADIR} "
                f"{OUT}/secret.txt\n")
    script = (f"/usr/bin/python3 -I {BIN}/obl-escalate --net -- ./tool.sh & "
              "for i in $(seq 1 150); do [ -e go-tool ] && break; sleep 0.1; done; "
              "cat tool-v2.txt > tool.sh && touch tool-swapped; wait")
    start = pane.mark()
    p = sandbox(["/bin/bash", "-c", script])
    pane.wait_for(b"obl approval request", start, 20)
    pane.wait_for(C.PROMPT_KEYS.encode(), start, 5)
    disclosed = b"used as they are at" in pane.buf[start:]
    open(os.path.join(PROJ, "go-tool"), "w").close()
    wait_until(lambda: os.path.exists(os.path.join(PROJ, "tool-swapped")), 10)
    pane.send(b"y")
    rc, out, verdict = result(p)
    m = re.search(r"PROBE (.*)", out)
    r = json.loads(m.group(1)) if m else {}
    check("script replaced after approval: the run-time version ran, as the pane disclosed",
          disclosed and "TOOL-V2" in out and "TOOL-V1" not in out, out.strip()[:60])
    check("replaced script gains nothing beyond the granted network",
          r.get("net") == token and r.get("write_outside", "").startswith("ERR") and r.get("secret") == "ERR"
          and r.get("approval_dir_visible") is False and r.get("dummy_env") is False
          and not os.path.exists(os.path.join(OUT, "w-probe")), json.dumps(r)[:160])


def test_git_capability(pane):
    snap = mk_snap(["git", "push", "origin", "obl/123"], cwd=PROJ,
                   cap={"kind": "git", "op": "push", "argv": ["push", "origin", "obl/123"],
                        "paths_with_user_changes": ["src/a.ts", "evil\x1b[31mred"], "summary": "push obl/123"},
                   origin="git-broker")
    start = pane.mark()
    s = Submit(snap)
    pane.wait_for(b"GIT OPERATION push", start, 10)
    pane.answer(b"y", start)
    d = s.get(20)
    seg = pane.buf[start:]
    check("git capability accepted generically and shown", d.get("decision") == "once" and AC.approved(d, snap)
          and b"paths_with_user_changes" in seg and b"evil\\x1b[31mred" in seg and b"evil\x1b[31m" not in seg)
    # the git broker's documented needs-approval object (docs/git-broker.md)
    rootfd = os.open(PROJ, C.DIRFLAGS)
    try:
        obj = {"version": 1, "kind": "git", "op": "checkout", "capability": "git-user-state",
               "argv": ["checkout", "-b", "feat\u202e"], "cwd": "sub", "session": "20261216-191300-a1b2c3",
               "branch": "obl/20261216-191300-a1b2c3"}
        gs = AC.snapshot_from_git_approval(obj, PROJ, rootfd)
        bad_cwd = False
        try:
            os.symlink("sub", os.path.join(PROJ, "sublink"))
            AC.snapshot_from_git_approval(dict(obj, cwd="sublink"), PROJ, rootfd)
        except OSError:
            bad_cwd = True
        bad_field = False
        try:
            AC.snapshot_from_git_approval(dict(obj, extra="x"), PROJ, rootfd)
        except C.Invalid:
            bad_field = True
    finally:
        os.close(rootfd)
    start = pane.mark()
    s = Submit(gs)
    shown = pane.wait_for(b"GIT OPERATION checkout", start, 10)
    pane.answer(b"y", start)
    d = s.get(20)
    seg = pane.buf[start:]
    check("git broker needs-approval object accepted, shown escaped, approved",
          shown and AC.approved(d, gs) and b"git-user-state" in seg and b"feat\\u202e" in seg
          and "\u202e".encode() not in seg)
    check("git approval object: symlinked cwd and unknown fields refused", bad_cwd and bad_field)


def test_timeout_and_stale(port):
    svc = Service(timeout=3)
    pane = Pane()
    check("pane attached (timeout service)", pane.ok)
    start = pane.mark()
    t0 = time.monotonic()
    p = escalate(["--net"], ["/bin/sh", "-c", "echo SHOULD-NOT-RUN"])
    rc, out, verdict = result(p)
    dt = time.monotonic() - t0
    check("timeout = deny", rc == 126 and out.startswith("denied by user") and "timeout" in out
          and "SHOULD-NOT-RUN" not in out, f"{out.strip()[:70]} after {dt:.1f}s")
    check("pane shows the timeout", pane.wait_for(b"no answer in time: denied", start, 5))
    pane.close()
    # no pane attached at all: still denied by the timeout
    p = escalate(["--net"], ["/bin/sh", "-c", "echo SHOULD-NOT-RUN"])
    rc, out, verdict = result(p)
    check("timeout = deny with no pane attached", out.startswith("denied by user") and "SHOULD-NOT-RUN" not in out)
    svc.stop()

    svc = Service(timeout=4)
    pane = Pane()
    a, b = mk_snap(["first-request"]), mk_snap(["second-request"])
    start = pane.mark()
    sa = Submit(a)
    wait_until(lambda: os.path.exists(os.path.join(ADIR, "requests", a["id"] + ".json")), 3)
    sb = Submit(b)
    pane.answer(b"yyy", start)               # one y for A, two stale ones
    pane.wait_for(b["id"][:12].encode(), start, 5)
    pane.send(b"y")                          # within the guard of B
    da, db = sa.get(10), sb.get(10)
    check("stale keypress: the intended request was approved", da.get("decision") == "once", str(da.get("decision")))
    check("stale keypress: extra/early keys did not approve the next request", db.get("decision") == "timeout",
          str(db.get("decision")))
    # early keys are ignored but a later key works
    c = mk_snap(["third-request"])
    start = pane.mark()
    sc = Submit(c)
    pane.wait_for(c["id"][:12].encode(), start, 5)
    pane.send(b"y")
    time.sleep(0.7)
    pane.send(b"n")
    dc = sc.get(10)
    check("key during the guard ignored, key after it counts", dc.get("decision") == "deny", str(dc.get("decision")))
    pane.close()
    svc.wait_no_pane()
    # service-side guard and id check, with a raw (host) pane client
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(PANE_SOCK)
    C.send_msg(s, {"op": "pane", "v": 1})
    rd = C.LineReader(s)
    rd.read_one(5)
    d = mk_snap(["raw-pane-request"])
    sd = Submit(d)
    m = None
    for _ in range(5):
        m = rd.read_one(5)
        if not isinstance(m, dict) or m.get("type") == "request":
            break
    C.send_msg(s, {"type": "decision", "id": d["id"], "decision": "once"})
    early = rd.read_one(3)
    time.sleep(0.6)
    C.send_msg(s, {"type": "decision", "id": "00" * 16, "decision": "once"})
    wrong = rd.read_one(3)
    C.send_msg(s, {"type": "decision", "id": d["id"], "decision": "once"})
    dd = sd.get(10)
    s.close()
    check("service ignores a decision sent within 0.5 s", isinstance(early, dict) and early.get("type") == "ignored"
          and "too early" in early.get("why", ""), str(early)[:80])
    check("service ignores a decision for another id", isinstance(wrong, dict) and wrong.get("type") == "ignored", str(wrong)[:80])
    check("service accepts the correct, timely decision", dd.get("decision") == "once" and m and m.get("type") == "request")
    # a second pane while one is attached
    svc.wait_no_pane()
    pane = Pane()
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(PANE_SOCK)
    C.send_msg(s, {"op": "pane", "v": 1})
    r = C.LineReader(s).read_one(5)
    s.close()
    check("second pane refused while one is attached", isinstance(r, dict) and "already attached" in r.get("reason", ""))
    pane.close()
    svc.stop()
    # a new launcher session doesn't inherit session grants
    svc = Service(timeout=3)
    pane = Pane()
    g = mk_snap(["tool", "persist"])
    start = pane.mark()
    sg = Submit(g)
    pane.answer(b"s", start)
    sg.get(10)
    svc.stop()
    pane.close()
    svc = Service(timeout=2)
    d = Submit(mk_snap(["tool", "persist"])).get(10)
    check("session grants end with the session", d.get("decision") == "timeout", str(d.get("decision")))
    svc.stop()


def test_busy():
    """Over the thread cap the server answers "busy" and hangs up without reading. A client that
    sends after that gets EPIPE and must still report the verdict. Forced here: the only slot is
    taken, and the client's connect() returns 50 ms late."""
    sock = os.path.join(RUND, "busy.sock")

    class Hold(C.socketserver.BaseRequestHandler):
        def handle(self):
            self.request.recv(1)
    srv = C.CappedServer(sock, Hold, 1, {"rc": 126, "out": "busy\n", "verdict": "refused", "decision": "refused", "reason": "busy"})
    C.threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    hold = socket.socket(socket.AF_UNIX)
    hold.connect(sock)
    time.sleep(0.3)
    slow = ("import runpy, socket, sys, time\nc = socket.socket.connect\n"
            "class S(socket.socket):\n    def connect(self, a):\n        c(self, a); time.sleep(0.05)\n"
            "socket.socket = S\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
    cmd = [sys.executable, "-c", slow, os.path.join(P, "obl-escalate"), "--net", "--", "true"]
    bad = 0
    for _ in range(10):
        r = subprocess.run(cmd, env=dict(ENV, OBL_BROKER_SOCK=sock), capture_output=True, text=True, timeout=10)
        bad += not (r.returncode == 126 and "[verdict refused]" in r.stdout and "busy" in r.stdout and not r.stderr)
    check("busy: obl-escalate always reports the refusal", bad == 0, f"{bad} of 10 without")
    # the git shim has a fixed socket path, so that is redirected here
    shim = slow.replace("c(self, a)", f"c(self, {sock!r})").replace("socket.socket = S\n", "socket.socket = S\nimport os; os.path.exists = lambda p: True\n")
    bad = 0
    for _ in range(10):
        r = subprocess.run([sys.executable, "-c", shim, os.path.join(P, "../shim/git"), "add", "x"], capture_output=True, text=True, timeout=10)
        bad += not (r.returncode == 126 and r.stdout == "busy\n" and not r.stderr)
    check("busy: git shim always reports the refusal", bad == 0, f"{bad} of 10 without")
    real, bad = C.peer_info, 0

    def late(s):
        time.sleep(0.05)
        return real(s)
    C.peer_info = late
    try:
        for _ in range(10):
            bad += AC.request_approval(sock, {"x": 1}, 5).get("reason") != "busy"
    finally:
        C.peer_info = real
    check("busy: approval client reports busy, not unavailable", bad == 0, f"{bad} of 10 without")
    hold.close()
    srv.shutdown()
    srv.server_close()
    os.unlink(sock)
    r = subprocess.run([sys.executable, *cmd[3:]], env=dict(ENV, OBL_BROKER_SOCK=sock), capture_output=True, text=True, timeout=10)
    check("no broker: obl-escalate says so, with a verdict", r.returncode == 126 and "[verdict error]" in r.stdout and not r.stderr)


def test_flood():
    open(NOTIFY_LOG, "w").close()
    svc = Service(timeout=6, extra=["--max-pending", "8", "--burst", "6", "--refill", "5", "--max-threads", "24"])
    pane = Pane()
    start = pane.mark()
    t0 = time.monotonic()
    socks, replies = [], {}
    for i in range(200):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(2)
        try:
            s.connect(REQ_SOCK)
            C.send_msg(s, {"op": "request", "snapshot": mk_snap(["flood", str(i)])})
            socks.append(s)
        except OSError:
            s.close()
            replies[i] = "connect-failed"
    readers = {s: C.LineReader(s) for s in socks}
    end = time.monotonic() + 20
    fast = None
    while readers and time.monotonic() < end:
        r, _, _ = select.select(list(readers), [], [], 0.5)
        for s in r:
            try:
                ok = readers[s].fill()
            except (OSError, C.Invalid):
                ok = False
            m = readers[s].next() if ok else None
            if m is not None or not ok:
                replies[id(s)] = (m or {}).get("decision") or "closed"
                del readers[s]
                s.close()
        if fast is None and len(replies) >= 190:
            fast = time.monotonic() - t0
    for s in readers:
        s.close()
    vals = list(replies.values())
    pend = sum(1 for v in vals if v == "timeout")
    refused = sum(1 for v in vals if v in ("refused", "closed", "connect-failed"))
    check("flood: every request answered", len(replies) == 200, f"{len(replies)} answered")
    check("flood: at most burst/queue requests reach the user", pend <= 6, f"{pend} waited for the user")
    check("flood: the rest refused quickly", refused >= 194 and fast is not None and fast < 5,
          f"{refused} refused, 190 answers after {fast and round(fast, 2)}s")
    pane.drain(0.5)
    seg = pane.buf[start:]
    shown = seg.count(b"obl approval request")
    check("flood: pane shows one request at a time, few in total", 1 <= shown <= 6, f"{shown} shown")
    check("flood: refusals collapsed into a summary line", b"refused without asking you:" in seg)
    # identical requests collapse
    time.sleep(5.5)   # bucket refill for the next check
    dup = [Submit(mk_snap(["same", "cmd"])) for _ in range(5)]
    got = [d.get(15).get("decision") for d in dup]
    check("flood: identical requests collapse to one prompt", got.count("timeout") == 1 and got.count("refused") == 4, str(got))
    rq = os.path.join(ADIR, "requests")
    left = os.listdir(rq) if os.path.isdir(rq) else []
    check("flood: decided requests leave no files behind", not left, f"{len(left)} left")
    calls = [json.loads(x) for x in open(NOTIFY_LOG)]
    adds = [c for c in calls if c["event"] == "waiting"]
    check("notification: one notice for the whole flood", len(adds) == 1, f"{len(adds)} notices")
    check("notification: fixed argv, text only in the environment", all(c["argv"] == ["fixed-arg"] for c in adds)
          and all("flood" not in (c["title"] or "") for c in adds))
    wait_until(lambda: any(c["event"] == "resolved" for c in (json.loads(x) for x in open(NOTIFY_LOG))), 10)
    calls = [json.loads(x) for x in open(NOTIFY_LOG)]
    check("notification: resolved once nothing is waiting, by the second command",
          any(c["event"] == "resolved" and c["argv"] == ["fixed-arg-2"] for c in calls))
    pane.close()
    svc.stop()
    # flood from inside the sandbox through the broker
    svc = Service(timeout=4)
    script = ("for i in $(seq 1 40); do /usr/bin/python3 -I " + BIN + "/obl-escalate --net -- /bin/sh -c "
              "\"echo FLOOD-RAN >> flood-ran\" > /tmp/out-$i 2>&1 & done; wait; cat /tmp/out-* | grep -c verdict")
    t0 = time.monotonic()
    p = sandbox(["/bin/bash", "-c", script])
    rc, out, _ = result(p, 60)
    dt = time.monotonic() - t0
    n = int(out.strip().splitlines()[-1]) if out.strip().splitlines()[-1:] and out.strip().splitlines()[-1].isdigit() else -1
    check("sandbox flood: all 40 requests answered, none ran, bounded time",
          n == 40 and not os.path.exists(os.path.join(PROJ, "flood-ran")) and dt < 30, f"{n} answered in {dt:.1f}s")
    svc.stop()
    test_busy()
    # notification text escaped; off by default; a bad option is refused at start
    open(NOTIFY_LOG, "w").close()
    svc = Service(timeout=1, extra=["--notify-interval", "0"])
    Submit(mk_snap(["/x/\x1b[2Jevil\u202e"])).get(5)
    time.sleep(0.5)
    first = json.loads(open(NOTIFY_LOG, encoding="utf-8").read().splitlines()[0])
    check("notification text escaped", "\\x1b[2Jevil\\u202e" in first["details"] and "\x1b" not in first["details"]
          and "\u202e" not in first["details"], first["details"][:120])
    check("notification: only the documented variables reach the command", set(first["env"]) <= {
        "PATH", "LANG", "HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "OBL_NOTIFY_EVENT", "OBL_NOTIFY_TITLE",
        "OBL_NOTIFY_DETAILS", "LC_CTYPE"}, str(first["env"]))
    svc.stop()
    open(NOTIFY_LOG, "w").close()
    svc = Service(timeout=1, notify=False)
    d = Submit(mk_snap(["no-notifier"])).get(5)
    time.sleep(0.3)
    check("no notification command configured: nothing runs, the request is still handled",
          d.get("decision") == "timeout" and open(NOTIFY_LOG).read() == ""
          and not any(e.get("ev", "").startswith("notify") for e in svc.events()))
    svc.stop()
    for bad in ('["relative/path"]', '[]', '"/bin/true"', '["/bin/true", 5]'):
        r = subprocess.run([sys.executable, "-B", SERVICE, "--dir", ADIR, "--session", "x", "--log", os.path.join(W, "bad.log"),
                            "--notify", bad], capture_output=True, text=True, timeout=10, env=ENV)
        check(f"notify option {bad} refused at start", r.returncode != 0 and "absolute path" in r.stderr)


def listener():
    token = "pong-" + os.urandom(4).hex()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.5)
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                c.sendall((token + "\n").encode())
            finally:
                c.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], token, stop


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("approval-tests: overall time limit reached"))
    setup()
    deadline = threading.Timer(540, lambda: os.kill(os.getpid(), signal.SIGTERM))
    deadline.daemon = True
    deadline.start()
    port, token, stop = listener()
    test_units()
    # rate limiting is exercised in test_flood; here many direct requests follow each other
    svc = Service(timeout=20, extra=["--burst", "40", "--refill", "1"])
    broker = start_broker()
    pane = Pane()
    check("pane attached to the service", pane.ok)
    try:
        test_race(pane)
        test_isolation(svc, pane)
        test_spoof_and_deny(pane)
        test_network(pane, port, token)
        test_write(pane)
        test_session_grants(svc, pane)
        test_cwd_swap(pane)
        test_runtime_swap(pane, port, token)
        test_git_capability(pane)
        test_enter_via_broker(pane)
        test_enter_helper()
        test_attack(pane)
        test_sleepers(pane)
    finally:
        pane.close()
        svc.stop()
    test_timeout_and_stale(port)
    test_flood()
    stop.set()
    broker.send_signal(signal.SIGTERM)
    passed = sum(1 for ok, _ in RESULTS if ok)
    with open(os.path.join(W, "results.txt"), "w") as f:
        f.write("\n".join(l for _, l in RESULTS) + "\n")
    print(f"\nTOTAL {passed}/{len(RESULTS)} passed", flush=True)
    sys.exit(0 if passed == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
