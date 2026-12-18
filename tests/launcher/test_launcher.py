#!/usr/bin/env python3
"""End-to-end tests of the `obl` command against the stub provider.
  timeout 590 python3 tests/launcher/test_launcher.py [group ...]
Groups: headless probe tui plugins suspend crash concurrent approve cli"""
import shlex
import sys

from harness import *

NAME = json.loads((Path(__file__).resolve().parents[2] / "config" / "brand.json").read_text())["name"]  # never hardcoded: it may change

want = set(sys.argv[1:])
GROUPS = []


def group(f):
    GROUPS.append(f)
    return f


def shell(cmd):
    return {"content": "", "tool_calls": [{"name": "shell", "arguments": {"command": cmd}}], "finish_reason": "tool_calls"}


def events(r):
    return [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]


def tool_output(ev):
    """Only what the tool printed: the command text itself must never satisfy a check."""
    return "\n".join(str(e["part"]["state"].get("output")) for e in ev if e["type"] == "tool_use")


def git(p, *a):
    return subprocess.run(["git", "-C", str(p), *a], capture_output=True, text=True).stdout.strip()


RUN = ("run", "--auto", "--format", "json", "--title", "t")


@group
def headless(e):
    p = e.project("head")
    e.stub("echo")
    r = e.obl("run", "hi", cwd=p)
    check("no key: refused, says how to set one, names the profile's variable",
          r.returncode == 3 and "obl key set" in r.stderr and "$STUB_API_KEY" in r.stderr, r.stderr)
    check("no key: nothing started or left", not e.leftovers(p, 1))
    r = e.obl("run", "--auto", "--format", "json", "--title", "t", "hi", cwd=p, env={"STUB_API_KEY": KEY})
    check("key from the profile's variable works", r.returncode == 0 and "Echo: hi" in r.stdout, r.stderr)
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    (p / "sub").mkdir()
    e.stub(script=[shell("pwd; echo made > made.txt && git add made.txt && git commit -m agent-commit; git status | head -3"),
                   {"content": "all done"}])
    r = e.obl(*RUN, "make a file", cwd=p / "sub")
    ev = events(r)
    out = tool_output(ev)
    check("tool call runs and the turn finishes", r.returncode == 0 and "all done" in r.stdout and "agent-commit" in out, r.stdout + r.stderr)
    check("started in a subfolder, works in the git root", (p / "made.txt").read_text() == "made\n" and f"{p}" in out, out)
    b = [x.strip("* ") for x in git(p, "branch", "--list", "obl/*").splitlines()]
    check("commit landed on one obl/<session> branch only", len(b) == 1 and git(p, "log", "-1", "--format=%s", b[0]) == "agent-commit"
          and git(p, "log", "-1", "--format=%s") == "first" and git(p, "symbolic-ref", "HEAD") == "refs/heads/main", b)
    check("no leftovers (processes, runtime dir, placeholders)", not e.leftovers(p), e.leftovers(p, 0))
    q = e.project("plain", git=False)
    e.obl("key", "set", "--default", "--stdin", cwd=q, inp=KEY + "\n")
    e.stub("echo")
    r = e.obl(*RUN, "plain folder", cwd=q)
    check("works in a plain folder with the default key", r.returncode == 0 and "Echo: plain folder" in r.stdout
          and "the default key" in r.stderr, r.stderr)
    r = e.obl(*RUN, "again", cwd=q)
    check("second launch doesn't repeat the key line", "default key" not in r.stderr, r.stderr)
    r = e.obl(*RUN, "x", "--continue", cwd=q)
    check("--continue passes through", r.returncode == 0 and "Echo: x" in r.stdout, r.stderr)
    r = e.obl("session", "list", cwd=q)
    check("engine command without a model call (session list)", r.returncode == 0, r.stdout + r.stderr)
    e.stub("error-500")
    r = e.obl(*RUN, "boom", cwd=q, timeout=170)
    check("provider error: non-zero or error event, no hang, no leftovers", ("error" in r.stdout or r.returncode) and not e.leftovers(q), r.stdout)
    e.stub("echo")
    r = subprocess.run(f"echo piped-text | {shlex.join(e.base)} run --auto --title t | cat", shell=True, cwd=q, env=e.env,
                       capture_output=True, text=True, timeout=90)
    check("stdin and stdout pipes work", r.returncode == 0 and "piped-text" in r.stdout, r.stdout + r.stderr)


@group
def probe(e):
    p = e.project("probe")
    (p / ".env").write_text("PROJECT_SECRET=hunter2\n")
    e.stub("echo")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    mid = KEY[6:18]                                  # only part of the key, so the probe can't find itself
    scan = (f"H={mid[:6]}; T={mid[7:]}; N=\"$H[{mid[6]}]$T\"; "       # a bracket: the search can't match its own command line
            "env | grep -c \"$N\"; cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' '\\n' | grep -c \"$N\"; "
            "grep -rl \"$N\" /run /tmp /home /etc --exclude='*.db*' --exclude-dir=log 2>/dev/null | head; echo END-KEY-SCAN; "
            "cat /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n' | grep -c '^OBL_SESSION_I[D]=' | sed 's/^/CONTROL-/'; "
            "ls -A ~ ~/.config ~/.local/state/obl ~/.local/state/obl/ledger 2>&1; echo END-LS; cat .env; echo END-ENV; "
            "ls /run/obl; ls -la $OBL_LEDGER_STATUS; touch $OBL_MEMORY_DIR/m && echo MEM-RW; touch $OBL_GLOBAL_MEMORY_DIR/m || echo GMEM-RO; "
            "touch $OPENCODE_CONFIG_DIR/x || echo CFG-RO; touch $OBL_BUNDLE_DIR/x || echo BUNDLE-RO; "
            "G=$(ls $OBL_BUNDLE_DIR/parsers/*.wasm | head -1); [ -s \"$G\" ] && head -c 4 $G >/dev/null && echo GRAMMARS-OK; "
            "touch $OBL_BUNDLE_DIR/parsers/x || echo PARSERS-RO; "
            "for v in OBL_PROJECT_ID OBL_PROJECT_DIR OBL_SESSION_ID OBL_VERSION; do [ -n \"${!v}\" ] && echo HAS-$v; done; "
            "ls -d .claude .vscode; mkdir -p deep/x && mkdir deep/x/.git; sleep 1; ls -A deep/x; echo END")
    e.stub(script=[shell("bash -c " + shlex.quote(scan)), {"content": "ok"}])
    r = e.obl(*RUN, "look around", cwd=p)
    o = tool_output(events(r))
    check("probe ran", "END" in o, r.stdout[-800:] + r.stderr)
    o1 = o.split("END-KEY-SCAN")[0]
    check("key is in no environment, command line or file inside the sandbox", re.search(r"^0\n0\n$", o1) is not None, o1[-300:])
    c = re.search(r"CONTROL-(\d+)", o)
    check("control: the same scan does find a known variable", c and int(c[1]) > 0, o[:300])
    check("no keys dir, ledger only as status/", "keys" not in o.split("END-LS")[0] and "ledger.jsonl" not in o, o)
    check("project .env is masked", "hunter2" not in o, o)
    for w in ("MEM-RW", "GMEM-RO", "CFG-RO", "BUNDLE-RO", "HAS-OBL_PROJECT_ID", "HAS-OBL_PROJECT_DIR", "HAS-OBL_SESSION_ID", "HAS-OBL_VERSION", "status.json"):
        check(f"contract: {w}", w in o, o[-700:])
    if (APP / "assets/parsers").is_dir():
        check("syntax grammars are readable through the bundle, and read-only", "GRAMMARS-OK" in o and "PARSERS-RO" in o, o[-600:])
    check("planted nested .git was quarantined", not (p / "deep/x/.git").exists())
    key_hits = subprocess.run(["grep", "-rlF", KEY, str(e.home / ".local"), str(e.home / "r"), str(p)], capture_output=True, text=True).stdout
    check("key is in no log, database, config or project file outside the sandbox", not key_hits.strip(), key_hits)
    check("key file modes", oct((e.home / ".config/obl/keys").stat().st_mode)[-3:] == "700" and
          all(oct(f.stat().st_mode)[-3:] == "600" for f in (e.home / ".config/obl/keys").iterdir()))
    sys_prompt = json.dumps(e.requests()[0]["body"])
    check("web tools are off, sandbox note is in the prompt", '"webfetch"' not in sys_prompt and "obl-escalate" in sys_prompt)
    # kill(0) must not reach the runner outside the sandbox through a shared process group
    e.stub(script=[shell("mkdir -p k/j; mkdir k/j/.git; echo x > k/j/.git/config; kill -KILL 0; sleep 2"), {"content": "survived"}])
    r = e.obl(*RUN, "kill the group", cwd=p)
    check("kill(0, KILL) from a tool can't hit the launcher side: sweep ran, nothing left", not (p / "k/j/.git").exists() and not e.leftovers(p), (r.returncode, r.stderr))
    e.stub(script=[shell("kill -KILL -1; sleep 2"), {"content": "survived"}])
    r = e.obl(*RUN, "kill all", cwd=p)
    check("kill(-1) inside ends only that session", not e.leftovers(p), (r.returncode, r.stderr))


def tui_start(e, p, *args, **kw):
    t = Tty(e, e.base + list(args), p, **kw)
    t.read(1.5)
    return t


@group
def tui(e):
    p = e.project("tui")
    e.stub("echo")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    t0 = time.time()
    t = tui_start(e, p)
    ok = t.until("Ask", 15) or b"\x1b[?1049h" in t.out
    check("interface starts in the alternate screen", ok and b"\x1b[?1049h" in t.out, t.text()[-300:])
    t.read(2)
    (W / "tui-start.txt").write_bytes(t.out)
    check("the provider isn't named on screen", "abliterat" not in t.text() and "Stub" not in t.text(), t.text()[-400:])
    check("true colour output", b"\x1b[38;2;" in t.out or b"48;2;" in t.out)
    n = len(t.out)
    for ch in "hello tui":
        t.send(ch.encode())
        t.read(0.03)
    t.read(0.5)
    t.send(b"\r")
    check("accepts a prompt and shows the echo reply", t.until("Echo: hello tui", 25, n), t.text(n)[-400:])
    n = len(t.out)
    fcntl.ioctl(t.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 140, 0, 0))
    t.read(1.5)
    far = [int(m) for m in re.findall(rb"\x1b\[(\d+);\d+H", t.out[n:])]
    check("resize reaches the interface (draws below row 30)", far and max(far) > 30, far[-5:])
    before = termios.tcgetattr(t.fd)
    n = len(t.out)
    t.send(b"\x03")
    t.read(0.5)
    if t.wait(2) is None:
        t.send(b"\x03")
    rc = t.rc if t.rc is not None else t.wait(20)
    check("Ctrl+C quits cleanly (exit code 0)", rc == 0, (rc, t.text(n)[-300:]))
    check("leaves the alternate screen", t.out.rfind(b"\x1b[?1049l") > t.out.rfind(b"\x1b[?1049h"))
    after = termios.tcgetattr(t.fd)
    check("terminal modes restored (echo, line editing)", after[3] & termios.ECHO and after[3] & termios.ICANON and not before[3] & termios.ICANON)
    check("no leftovers after the interface", not e.leftovers(p), e.leftovers(p, 0))

    # a git setting whose program obl can't determine is shown to the user as a sandbox note
    q = e.project("tui-note")
    subprocess.run(["git", "-C", str(q), "config", "alias.dyn", "!$OBL_NO_SUCH_VAR/run.sh"], check=True)
    e.obl("key", "set", "--stdin", cwd=q, inp=KEY + "\n")
    t = tui_start(e, q)
    shown = t.until("Sandbox note", 20)
    check("an undeterminable git setting is shown as a sandbox note", shown and "alias.dyn" in t.text(), t.text()[-600:])
    t.send(b"\x03")
    if t.wait(5) is None:
        t.send(b"\x03")
        t.wait(20)
    check("no leftovers after the note test", not e.leftovers(q), e.leftovers(q, 0))


@group
def plugins(e):
    """What the plugins need from the launcher, and the size of the base prompt."""
    p = e.project("plug")
    (p / "AGENTS.md").write_text("PROJECT-INSTRUCTIONS-MARK\n")
    e.stub("echo")
    (e.home / ".config/obl/AGENTS.md").write_text("GLOBAL-INSTRUCTIONS-MARK\n")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    e.obl(*RUN, "x", cwd=p)
    q = e.requests()[0]
    body, hdr = q["body"], {k.lower(): v for k, v in q["headers"].items()}
    sysb = sum(len(json.dumps(m["content"], ensure_ascii=False).encode()) for m in body["messages"] if m["role"] == "system")
    toolb = len(json.dumps(body.get("tools", []), ensure_ascii=False).encode())
    names = [t["function"]["name"] for t in body.get("tools", [])]
    txt = json.dumps(body)
    print(f"     main request: system {sysb} B, tools {toolb} B, total {sysb + toolb} B; tools: {', '.join(names)}")
    check("base prompt stays small (no skills from the real home)", sysb + toolb < 30000 and str(Path.home() / ".claude") not in txt, sysb + toolb)
    check("project and global AGENTS.md are both in the prompt", "PROJECT-INSTRUCTIONS-MARK" in txt and "GLOBAL-INSTRUCTIONS-MARK" in txt)
    check("memory tools are there", "memory_save" in names, names)
    check("cache hint header reaches the provider, with the engine's session id", hdr.get("x-abliteration-session-id", "").startswith("ses_"), hdr)
    check("no launcher key placeholder or client header leaks to the provider", "held-by-the-launcher" not in json.dumps(q))
    e.stub(script=[shell("seq 1 4000; ls $XDG_DATA_HOME/obl"), {"content": "ok"}])
    r = e.obl("run", "--format", "json", "--title", "t", "x", cwd=p)
    o = tool_output(events(r))
    data = next((e.home / ".local/share/obl/projects").glob("*/data/obl"))
    check("long output is trimmed and the full text saved", len(o) < 20000 and "3999" in o, (len(o), o[:300]))
    (data / "lean/tool-output").mkdir(parents=True, exist_ok=True)
    (data / "lean/tool-output/probe.txt").write_text("FULL-TEXT-MARK\n")
    e.stub(script=[{"content": "", "tool_calls": [{"name": "read", "arguments": {"path": str(data / "lean/tool-output/probe.txt")}}],
                    "finish_reason": "tool_calls"}, {"content": "ok"}])
    r = e.obl("run", "--format", "json", "--title", "t", "x", cwd=p)
    check("agent may read saved full outputs", "FULL-TEXT-MARK" in r.stdout, r.stdout[-700:])
    c = e.home / ".config/obl/config.toml"
    c.write_text('savers = false\n' + c.read_text())
    e.stub("echo")
    c.write_text('savers = false\n' + c.read_text())
    e.obl(*RUN, "x", cwd=p)
    check("savers = false: no cache hint header", "x-abliteration-session-id" not in {k.lower() for k in e.requests()[0]["headers"]})


@group
def suspend(e):
    """Under a real shell with job control: Ctrl+Z, fg, quit."""
    p = e.project("susp")
    e.stub("echo")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    t = Tty(e, ["/bin/bash", "--norc", "-i"], p)
    t.read(0.5)
    t.send((shlex.join(e.base) + "\n").encode())
    check("interface starts under a shell", t.until("Ask", 15) or b"\x1b[?1049h" in t.out, t.text()[-200:])
    t.read(2)
    n = len(t.out)
    t.send(b"\x1a")
    check("Ctrl+Z returns to the shell", t.until("Stopped", 8, n), t.text(n)[-300:])
    t.send(b"echo in-$((40+2))-shell\n")
    check("the shell works while suspended", t.until("in-42-shell", 5, n))
    t.read(7)                                        # longer than the watcher's 5 s staleness limit
    n = len(t.out)
    t.send(b"fg\n")
    t.read(3)
    for ch in "after fg":
        t.send(ch.encode())
        t.read(0.03)
    t.send(b"\r")
    check("fg brings it back and it still answers", t.until("Echo: after fg", 25, n), t.text(n)[-300:])
    n = len(t.out)
    t.send(b"\x03")
    t.read(4)                                        # one Ctrl+C quits; a second one would go to the shell
    t.send(b"echo rc=$?\nexit\n")
    t.wait(10)
    check("quits to the shell", "rc=0" in t.text(n), t.text(n)[-200:])
    check("no leftovers after suspend", not e.leftovers(p), e.leftovers(p, 0))


@group
def crash(e):
    p = e.project("crash")
    e.stub("echo")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    for sig in (signal.SIGTERM, signal.SIGKILL):
        t = tui_start(e, p)
        t.until("Ask", 10)
        t.read(1)
        os.kill(t.pid, sig)
        rc = t.wait(15)
        left = e.leftovers(p, 25)
        check(f"interface + {sig.name} to the launcher: nothing left", not left, left)
        t.read(1)
        check(f"interface + {sig.name}: terminal restored", t.out.rfind(b"\x1b[?1049l") > t.out.rfind(b"\x1b[?1049h"), rc)
    t = tui_start(e, p)
    t.until("Ask", 10)
    t.read(1)
    os.close(t.fd)                                   # the terminal window is closed
    end = time.time() + 20
    while time.time() < end and not os.waitpid(t.pid, os.WNOHANG)[0]:
        time.sleep(0.1)
    left = e.leftovers(p, 25)
    check("closing the terminal (hangup): nothing left", not left, left)
    e.stub("slow", delay=0.4)
    r = e.popen(*RUN, "cut off half way", cwd=p)
    end = time.time() + 20
    while time.time() < end and not e.requests():
        time.sleep(0.05)
    r.terminate()
    r.wait(45)
    time.sleep(0.3)
    last = [json.loads(x) for x in (e.home / ".local/state/obl/ledger/ledger.jsonl").read_text().splitlines()]
    last = [x for x in last if x.get("t") == "settle"][-1:]
    check("a reply cut off by SIGTERM is still billed at its real usage", last and last[0].get("usage") == "reported", last)
    check("nothing left after that", not e.leftovers(p), e.leftovers(p, 0))
    e.stub(script=[shell("echo started > s.txt; (setsid nohup sleep 300 &) ; sleep 60"), {"content": "x"}] * 3)
    for how in ("INT", "KILL", "HUP"):
        (p / "s.txt").unlink(missing_ok=True)
        r = e.popen(*RUN, "long", cwd=p)
        end = time.time() + 20
        while time.time() < end and not (p / "s.txt").exists():
            time.sleep(0.1)
        r.send_signal(getattr(signal, "SIG" + how))
        try:
            rc = r.wait(20)
        except subprocess.TimeoutExpired:
            rc = "timeout"
        left = e.leftovers(p, 25)
        check(f"headless + SIG{how} during a tool call: ends, nothing left (a detached child included)", rc != "timeout" and not left, (rc, left))
    # everything dies at once, as in a power loss: no process is left to clean up
    e.stub(script=[shell("echo started > s.txt; sleep 60"), {"content": "x"}])
    (p / "s.txt").unlink(missing_ok=True)
    r = e.popen(*RUN, "long", cwd=p)
    end = time.time() + 20
    while time.time() < end and not (p / "s.txt").exists():
        time.sleep(0.1)
    mine = [int(x.split(":")[0]) for x in e.leftovers(wait=0) if x.split(":")[0].isdigit()]
    for sig in (signal.SIGSTOP, signal.SIGKILL):
        for pid in mine:
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
    r.wait(10)
    time.sleep(0.5)
    n = len(e.leftovers(p, 0))
    if (p / ".idea").is_dir():
        (p / ".idea").chmod(0o755)                   # stands in for a folder the user made meanwhile
    check("control: killing everything at once does leave things", n > 5, n)
    e.stub("echo")
    r = e.obl(*RUN, "fine again", cwd=p)
    left = e.leftovers(p, 3)
    check("next start cleans that up, but not a folder that isn't exactly ours", left == [".idea"], left)
    check("works again after the crashes", r.returncode == 0 and "Echo: fine again" in r.stdout, r.stderr)


@group
def concurrent(e):
    a, b = e.project("ca"), e.project("cb")
    (a / "nested").mkdir()
    subprocess.run(["git", "init", "-q", str(a / "nested")])
    e.stub("slow", delay=1.5)
    e.obl("key", "set", "--default", "--stdin", cwd=a, inp=KEY + "\n")
    p1 = e.popen(*RUN, "first", cwd=a)
    time.sleep(1.5)
    r = e.obl(*RUN, "same", cwd=a)
    check("second session in the same project is refused clearly", r.returncode == 4 and "already running in this project" in r.stderr, r.stderr)
    r = e.obl(*RUN, "nested", cwd=a / "nested")
    check("overlapping project (repo inside the repo) is refused clearly", r.returncode == 4 and "overlaps" in r.stderr, r.stderr)
    p2 = e.popen(*RUN, "second", cwd=b)
    o1, o2 = p1.communicate(timeout=90)[0], p2.communicate(timeout=90)[0]
    check("two projects at once both finish", p1.returncode == 0 and p2.returncode == 0 and b"step_finish" in o1 and b"step_finish" in o2, (o1[-300:], o2[-300:]))
    check("no leftovers after both", not e.leftovers(a) and not e.leftovers(b))


@group
def approve(e):
    p = e.project("appr")
    out = W / "granted"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    e.obl("approve", cwd=p)
    r = e.obl("approve", cwd=p)
    check("approve without a session: clear message", r.returncode == 1 and "no running" in r.stderr, r.stderr)
    e.stub("echo")
    e.obl("key", "set", "--stdin", cwd=p, inp=KEY + "\n")
    for key, word in ((b"y", "granted"), (b"n", "denied")):
        e.stub(script=[shell(f"obl-escalate --net --reason test -- sh -c 'echo {word} > {word}-here'; echo rc=$?"), {"content": "ok"}])
        r = e.popen(*RUN, "escalate", cwd=p)
        time.sleep(1.0)
        t = Tty(e, e.base + ["approve"], p)
        seen = t.until("allow once", 20) or t.until("=", 1)
        t.read(1.2)
        t.send(key)
        o = r.communicate(timeout=60)[0].decode()
        t.wait(10)
        if key == b"y":
            check("approved command runs inside the session sandbox", (p / "granted-here").exists() and "rc=0" in o, (t.text()[-200:], o[-1800:]))
        else:
            check("denied command doesn't run", not (p / "denied-here").exists() and "denied by user" in o, (t.text()[-300:], o[-500:]))
        check("the pane exits with the session", t.rc is not None)
    url = e.stub("echo")
    py = f"import urllib.request,urllib.error\ntry: urllib.request.urlopen('{url}/models',timeout=3)\nexcept urllib.error.HTTPError as x: print('REACHED',x.code)\nexcept Exception as x: print('NO-NET',type(x).__name__)"
    cmd = "python3 -c " + shlex.quote(py)
    e.stub(script=[shell(f"{cmd}; echo ---; obl-escalate --net --reason test -- {cmd}"), {"content": "ok"}])
    r = e.popen(*RUN, "net", cwd=p)
    time.sleep(1.0)
    t = Tty(e, e.base + ["approve"], p)
    t.until("allow once", 20)
    t.read(1.2)
    t.send(b"y")
    o = tool_output([json.loads(x) for x in r.communicate(timeout=60)[0].decode().splitlines() if x.startswith("{")])
    t.wait(10)
    a, _, b = o.partition("---")
    check("network: unreachable in the session, reachable in the approved command", "NO-NET" in a and "REACHED" in b, o)
    e.stub(script=[shell(f"obl-escalate --write {e.home}/.config/obl -- true; obl-escalate --write {e.home} -- true; echo END"), {"content": "ok"}])
    r = e.obl(*RUN, "bad", cwd=p)
    o = tool_output(events(r))
    check("write approvals outside the project are refused, with a message for the agent",
          o.count("obl broker refused") == 2 and o.count("to do that step") == 2, o)
    e.stub(script=[shell(f"obl-escalate --net --reason bar -- true"), {"content": "ok"}, {"content": "ok"}])
    t = tui_start(e, p, "--continue")                # that session has a title, so no title request takes the entry
    t.until("Ask", 10)
    t.read(1.5)
    n = len(t.out)
    for ch in "ask me":
        t.send(ch.encode())
        t.read(0.03)
    t.send(b"\r")
    check("the interface says an approval is waiting", t.until("1 approval waiting", 20, n), t.text(n)[-500:])
    run = next(x for x in (e.home / "r").iterdir() if x.name != ".start")
    st = json.loads((run / "status/status.json").read_text())
    check("status folder: this session only", set(st["sessions"]) <= {run.name} and "day_spent" in st
          and sorted(x.name for x in (run / "status").iterdir()) == ["approvals.json", "status.json"], st)
    a = Tty(e, e.base + ["approve"], p)
    for _ in range(3):                               # the script may ask a second time
        n = len(a.out)
        if not a.until("allow once", 10 if not n else 3, n):
            break
        a.read(1.2)
        a.send(b"n")
        t.read(0.5)                                  # an unread terminal fills up and pauses the launcher
    t.read(2)
    check("the count goes back to 0 after the answer", json.loads((run / "status/approvals.json").read_text())["count"] == 0)
    a.read(1)
    t.send(b"\x03")
    if t.wait(4) is None:
        t.send(b"\x03")
        t.wait(15)
    a.wait(10)
    check("no leftovers after approvals", not e.leftovers(p), e.leftovers(p, 0))


@group
def cli(e):
    p = e.project("cli")
    for a, w in ((["--help"], "key set"), (["--version"], NAME + " 0."), (["projects"], "no projects yet")):
        r = e.obl(*a, cwd=p)
        check(f"{a[0]}", r.returncode == 0 and w in r.stdout, r.stdout + r.stderr)
    for a in (["serve"], ["upgrade"], ["uninstall"], ["service", "start"], ["auth", "login"], ["pair"], ["plugin", "add", "x"],
              ["mcp", "add", "x"], ["--server", "http://x"], ["run", "--server=http://x", "hi"], ["-c", "serve"], ["-s", "x", "serve"], ["nosuch"]):
        r = e.obl(*a, cwd=p)
        check(f"blocked: {' '.join(a)}", r.returncode == 2 and r.stderr.startswith(NAME + ": "), (r.returncode, r.stderr))
    r = e.obl("key", "set", KEY, cwd=p)
    check("a key typed as an argument is refused and not echoed", r.returncode == 2 and KEY not in r.stdout + r.stderr, r.stderr)
    e.stub("echo")
    c = e.home / ".config/obl/config.toml"
    for text, w in (("a = = 1\n", "line 1"), ("theme = 5\n", "line 1: theme"), ("\nbogus = 1\n", "line 2: bogus"),
                    ("[limits]\nday = -1\n", "line 2: limits.day"), ('provider = "nope"\n', "no profile called"),
                    ('provider="teststub"\n[roles.main]\neffort = "huge"\n', "line 3: roles.main.effort"), ("[roles.boss]\n", "roles.boss"),
                    ('savers = "yes"\n', "line 1: savers")):
        c.write_text(text)
        r = e.obl("run", "x", cwd=p)
        check(f"bad config: {text.strip()[-28:]!r}", r.returncode == 2 and w in r.stderr, r.stderr)
    c.unlink()
    r = e.obl("run", "x", cwd=p)
    check("example config written once, all commented", c.exists() and all(x.startswith("#") or not x.strip() for x in c.read_text().splitlines()))
    c.write_text("theme = \"obl\"\n")
    e.obl("run", "x", cwd=p)
    check("existing config is left alone", c.read_text() == "theme = \"obl\"\n")
    r = e.obl("run", "x", cwd=e.home.parent)         # contains the test home
    check("refuses a folder that contains the home directory", r.returncode == 2 and "home directory" in r.stderr, r.stderr)
    r = e.obl("run", "x", cwd=e.home / ".config")
    check("refuses a folder that overlaps obl's own data", r.returncode == 2 and "own data" in r.stderr, r.stderr)
    r = e.obl("run", "x", cwd=APP)
    check("refuses the folder it runs from", r.returncode == 2 and ("rewrite its own launcher" in r.stderr or "home directory" in r.stderr), r.stderr)
    r = e.obl("doctor", cwd=p)
    check("doctor runs", "bubblewrap" in r.stdout and KEY not in r.stdout, r.stdout + r.stderr)
    r = e.obl("spend", cwd=p)
    check("spend status runs", r.returncode == 0 and ("nothing spent" in r.stdout or "today" in r.stdout), r.stdout + r.stderr)
    r = e.obl("spend", "approve", cwd=p)
    check("spend approve without a target explains itself", r.returncode == 1 and "--day" in r.stderr, r.stderr)
    r = e.obl("spend", "approve", "--day", cwd=p)
    check("spend approve --day", r.returncode == 0 and "approved" in r.stdout, r.stdout + r.stderr)


@group
def termfilter(e):
    """The filter on the sandbox's output: each query dropped, split at every byte, and the rest untouched."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from launcher.session import OutputFilter

    def run(chunks):
        f = OutputFilter()
        return b"".join(f.feed(c) for c in chunks)

    def bytewise(b):
        return run([b[i:i + 1] for i in range(len(b))])
    dropped = {
        "OSC 52 read (BEL)": b"\x1b]52;c;?\x07", "OSC 52 read (ST)": b"\x1b]52;;?\x1b\\", "OSC 1337": b"\x1b]1337;ReportCellSize\x07",
        "OSC 5113": b"\x1b]5113;x\x1b\\", "OSC 5522": b"\x1b]5522;type=read\x07", "CSI 20 t": b"\x1b[20t", "CSI 21 t": b"\x1b[21t",
        "ENQ": b"\x05", "ENQ inside CSI": b"\x1b[2\x051t", "DECRQCRA": b"\x1b[1;1;1;1;1;1*y", "media copy": b"\x1b[5i",
        "private media copy": b"\x1b[?5i", "C1 CSI 21 t": b"\xc2\x9b21t", "C1 OSC 52 read": b"\xc2\x9d52;c;?\xc2\x9c",
        "DEL inside CSI": b"\x1b[2\x7f1t", "invalid byte inside CSI": b"\x1b[2\xe2\x82\xac1t", "ESC, C0, then [": b"\x1b\n[21t"}
    for name, seq in dropped.items():
        out = b"a" + seq + b"b"
        want_out = b"ab" if name != "ESC, C0, then [" else b"a\nb"
        check(f"dropped: {name}", run([out]) == want_out and bytewise(out) == want_out, repr(bytewise(out)))
    kept = {"OSC 52 write": b"\x1b]52;c;aGVsbG8=\x07", "colours": b"\x1b[38;2;1;2;3m\x1b[0m", "window size": b"\x1b[14t\x1b[18t",
            "device attributes": b"\x1b[c\x1b[>0q", "mode query": b"\x1b[?2026$p", "colour query": b"\x1b]11;?\x07",
            "title": b"\x1b]0;t\x07", "kitty keys query": b"\x1b[?u", "cursor position": b"\x1b[6n",
            "UTF-8 text": "h\u00e9llo \u0153 \u2588".encode(), "DCS": b"\x1bP1$r0m\x1b\\", "graphics APC": b"\x1b_Ga=T;AAAA\x1b\\"}
    for name, seq in kept.items():
        out = b"a" + seq + b"b"
        check(f"kept: {name}", run([out]) == out and bytewise(out) == out, repr(bytewise(out)))
    big = b"\x1b]52;c;" + b"A" * 3_000_000 + b"\x07"
    check("kept: a 3 MB OSC 52 write streams through", run([big[i:i + 65536] for i in range(0, len(big), 65536)]) == big)


if __name__ == "__main__":
    for g in GROUPS:
        if want and g.__name__ not in want:
            continue
        print(f"== {g.__name__}")
        e = Env(g.__name__[0] + str(GROUPS.index(g)))
        try:
            g(e)
        except Exception as ex:
            import traceback
            traceback.print_exc()
            check(f"{g.__name__} finished without an exception", False, ex)
        finally:
            e.close()
    finish()
