"""Helpers for the launcher tests: a throwaway home, the stub provider, a pty driver, leftover checks.
Everything lives in $OBL_TEST_DIR/launcher, by default ~/.cache/obl-tests/launcher. The real ~/.config/obl is never used. Engine: $OBL_ENGINE or the build."""
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
import fcntl
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Outside any git repository: projects without their own .git must not be taken as part of this checkout.
W = Path(os.environ.get("OBL_TEST_DIR") or Path.home() / ".cache" / "obl-tests") / "launcher"
APP = Path(os.environ.get("OBL_TEST_APP") or ROOT)      # the checkout, or an installed copy
KEY = "dummy-TESTKEY-0123456789-wxyz"          # not a real key
CONTROL = (".git", ".obl", ".opencode", ".agents", ".claude", ".codex", ".vscode", ".idea", ".zed", ".cursor", ".devcontainer", ".husky")
fails = []
passes = 0


def check(name, ok, detail=""):
    global passes
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"   [{str(detail)[-900:]}]"), flush=True)
    if ok:
        passes += 1
    else:
        fails.append(name)
    return ok


def finish():
    print(f"\n{passes} passed, {len(fails)} failed" + (": " + "; ".join(fails) if fails else ""))
    sys.exit(1 if fails else 0)


class Env:
    def __init__(self, name="h"):
        self.home = W / name
        if self.home.exists():
            subprocess.run(["chmod", "-R", "u+w", str(self.home)])       # an installed version is read-only
        shutil.rmtree(self.home, ignore_errors=True)
        self.home.mkdir(parents=True)
        self.n = 0
        self.procs = []
        self.base = [str(APP / "bin/obl"), "--test-home", str(self.home)]
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("OBL_") or k == "OBL_ENGINE"}
        self.env.pop("ABLIT_KEY", None)
        self.env["TERM"] = "xterm-256color"

    def project(self, name, git=True):
        p = W / f"{self.home.name}-{name}"
        for d in ([p] if p.exists() else []):
            subprocess.run(["chmod", "-R", "u+rwx", str(d)])
        shutil.rmtree(p, ignore_errors=True)
        p.mkdir(parents=True)
        if git:
            g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", "-C", str(p)]
            subprocess.run(g + ["init", "-q"], check=True)
            (p / "a.txt").write_text("one\n")
            subprocess.run(g + ["add", "."], check=True)
            subprocess.run(g + ["commit", "-qm", "first"], check=True)
        return p

    def stub(self, scenario="echo", script=None, delay=0.2):
        self.n += 1
        log = self.home / f"stub{self.n}.jsonl"
        if script is not None:
            f = self.home / f"script{self.n}.json"
            f.write_text(json.dumps(script))
            scenario = f"script:{f}"
        p = subprocess.Popen([sys.executable, str(ROOT / "tests/stub_provider/server.py"), "--port", "0", "--log", str(log),
                              "--scenario", scenario, "--slow-delay", str(delay)], stdout=subprocess.PIPE, text=True)
        self.procs.append(p)
        url = p.stdout.readline().strip()
        prof = (ROOT / "providers/stub.toml").read_text()
        prof = re.sub(r'base_url = ".*"', f'base_url = "{url}"', prof)
        c = self.home / ".config/obl"
        (c / "providers").mkdir(parents=True, exist_ok=True)
        (c / "providers/teststub.toml").write_text(prof)
        (c / "config.toml").write_text('provider = "teststub"\n[limits]\nsession = 20\nday = 50\n')
        self.log = log
        return url

    def requests(self):
        return [json.loads(x) for x in self.log.read_text().splitlines() if '"POST"' in x] if self.log.exists() else []

    def obl(self, *args, cwd=None, inp=None, timeout=90, env=None):
        return subprocess.run(self.base + list(args), cwd=cwd or self.home, input=inp, capture_output=True, text=True,
                              timeout=timeout, env={**self.env, **(env or {})}, stdin=None if inp is not None else subprocess.DEVNULL)

    def popen(self, *args, cwd=None, env=None):
        p = subprocess.Popen(self.base + list(args), cwd=cwd or self.home, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env={**self.env, **(env or {})})
        self.procs.append(p)
        return p

    def leftovers(self, project=None, wait=12):
        """Processes, runtime dirs and placeholder dirs left behind (polls until none, or the time is up)."""
        end = time.time() + wait
        while True:
            left = []
            stubs = {p.pid for p in self.procs if p.poll() is None and "stub_provider" in " ".join(map(str, p.args))}
            for d in os.listdir("/proc"):
                if d.isdigit() and int(d) not in stubs | {os.getpid()}:
                    try:
                        c = Path(f"/proc/{d}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
                    except OSError:
                        continue
                    if str(self.home) in c:
                        left.append(f"{d}: {c[:160]}")
            run = self.home / "r"
            left += [str(x) for x in run.iterdir() if x.name != ".start"] if run.is_dir() else []
            if project:
                left += [n for n in CONTROL if (project / n).is_dir() and not any((project / n).iterdir())]
            if not left or time.time() > end:
                return left
            time.sleep(0.2)

    def close(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()


class Tty:
    """Runs a command as a shell would: session leader with a controlling pty, in the foreground."""

    def __init__(self, e, args, cwd, rows=30, cols=100, env=None):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(cwd)
            os.execve(args[0], args, {**e.env, **(env or {})})
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.out, self.rc = b"", None

    def read(self, secs):
        end = time.time() + secs
        while time.time() < end:
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    d = os.read(self.fd, 65536)
                except OSError:
                    return False
                if not d:
                    return False
                self.out += d
                # answer the cursor-position and device-attribute queries a real terminal answers
                if b"\x1b[6n" in d:
                    os.write(self.fd, b"\x1b[1;1R")
                if b"\x1b[c" in d:
                    os.write(self.fd, b"\x1b[?62;22c")
        return True

    def text(self, since=0):
        """Visible characters, with escape sequences and spacing removed (the interface positions text cell by cell)."""
        s = re.sub(rb"\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[P_][^\x1b]*\x1b\\|\x1b\[[0-9;:?<>=]*[ -/]*[@-~]|\x1b.", b"", self.out[since:])
        return re.sub(r"\s+", "", s.decode("utf-8", "replace"))

    def until(self, what, secs, since=0):
        end = time.time() + secs
        while time.time() < end:
            if what.replace(" ", "") in self.text(since):
                return True
            if not self.read(0.2):
                break
        return what.replace(" ", "") in self.text(since)

    def send(self, b):
        os.write(self.fd, b)

    def wait(self, secs=20):
        end = time.time() + secs
        while time.time() < end:
            self.read(0.1)
            p, st = os.waitpid(self.pid, os.WNOHANG)
            if p:
                self.rc = os.waitstatus_to_exitcode(st)
                self.read(0.2)
                return self.rc
        return None
