"""Shared harness for obl-memory / obl-lean tests: patched obl, headless, against tests/stub_provider.
Python stdlib only. Binary: $OBL_BIN, else the upstream build. Scratch: $OBL_TEST_SCRATCH or $TMPDIR/obl-plugins-test."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OBL = Path(os.environ.get("OBL_BIN") or ROOT / "upstream/packages/cli/dist/cli-linux-x64/bin/obl")
# Outside the repo on purpose: obl finds skills in every ancestor folder of the project, so a scratch dir under the repo
# would pull skills from the user's folders into the prompt and change the byte counts.
SCRATCH = Path(os.environ.get("OBL_TEST_SCRATCH") or Path(os.environ.get("TMPDIR") or "/tmp") / "obl-plugins-test")

procs = []
fails = []
passes = 0


def check(name, cond, detail=""):
    global passes
    if cond:
        passes += 1
        print(f"PASS {name}")
    else:
        fails.append(name)
        print(f"FAIL {name} {str(detail)[:600]}")


def cleanup(*_):
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()


signal.signal(signal.SIGTERM, lambda *a: (cleanup(), sys.exit(143)))


def finish():
    cleanup()
    print(f"\n{passes} passed, {len(fails)} failed")
    for f in fails:
        print("  FAILED:", f)
    sys.exit(1 if fails else 0)


def start_stub(case: Path, scenario: str, script=None):
    log = case / "stub-requests.jsonl"
    out = case / "stub.out"
    env = dict(os.environ)
    if script is not None:
        (case / "agent-script.json").write_text(json.dumps(script))
        env["STUB_AGENT_SCRIPT"] = str(case / "agent-script.json")
        scenario = "agent-script"
    p = subprocess.Popen(
        [sys.executable, str(ROOT / "tests/plugins/stub_agent.py"), "--port", "0", "--scenario", scenario, "--log", str(log)],
        stdout=open(out, "w"), stderr=subprocess.STDOUT, env=env)
    procs.append(p)
    for _ in range(50):
        time.sleep(0.1)
        t = out.read_text().strip()
        if t.startswith("http"):
            return p, t.splitlines()[0], log
    raise RuntimeError("stub did not start")


def chat_requests(log: Path):
    if not log.exists():
        return []
    reqs = [json.loads(l) for l in log.read_text().splitlines() if l.strip()]
    return [r for r in reqs if r.get("method") == "POST" and "chat/completions" in r.get("path", "")]


def is_title(req):
    """Title and other helper requests have no tools; primary agent requests carry the tool list."""
    return not req["body"].get("tools")


def sys_text(req):
    return "\n".join(m["content"] if isinstance(m["content"], str) else json.dumps(m["content"])
                     for m in req["body"]["messages"] if m["role"] == "system")


class Case:
    """An isolated config/data dir, a stub, and a bundle holding only the plugins under test."""

    def __init__(self, name, plugins=("obl-memory", "obl-lean"), scenario="echo", obl=None, memory=None,
                 lean=None, extra_env=None, agents_patch=None, script=None, home=True, config_patch=None):
        self.dir = SCRATCH / name
        shutil.rmtree(self.dir, ignore_errors=True)
        for d in ("config", "data", "state", "cache", "work", "mem", "gmem", "bundle/plugins"):
            (self.dir / d).mkdir(parents=True)
        self.scenario = scenario
        self.home = home
        self.stub, url, self.stublog = start_stub(self.dir, scenario, script)
        cfg = json.loads(subprocess.run([str(ROOT / "scripts/gen-config"), "stub", "--base-url", url],
                                        capture_output=True, text=True, check=True).stdout)
        cfg["_obl"]["memory"] = memory or {}
        cfg["_obl"]["lean"] = lean or {}
        for k, v in (agents_patch or {}).items():
            cfg["agents"][k].update(v)
        for k, v in (config_patch or {}).items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
        (self.dir / "config/opencode.jsonc").write_text(json.dumps(cfg))
        for p in plugins:
            (self.dir / "bundle/plugins" / p).symlink_to(ROOT / "plugins" / p)
        self.extra_env = extra_env or {}
        self.obl = Path(obl) if obl else OBL

    @property
    def work(self):
        return self.dir / "work"

    def env(self, **extra):
        e = dict(os.environ)
        for k in list(e):
            if k.startswith("OBL_"):
                e.pop(k)
        e.update(
            PATH=f"{Path.home()}/.bun/bin:" + e["PATH"],
            OPENCODE_CONFIG_DIR=str(self.dir / "config"), XDG_DATA_HOME=str(self.dir / "data"),
            XDG_STATE_HOME=str(self.dir / "state"), XDG_CACHE_HOME=str(self.dir / "cache"),
            XDG_CONFIG_HOME=str(self.dir / "xdgconf"),
            OPENCODE_DISABLE_CLAUDE_CODE="1", OPENCODE_DISABLE_MODELS_FETCH="1", STUB_API_KEY="dummy",
            OBL_BUNDLE_DIR=str(self.dir / "bundle"), OBL_MEMORY_DIR=str(self.dir / "mem"),
            OBL_GLOBAL_MEMORY_DIR=str(self.dir / "gmem"), OBL_PROJECT_ID="test-000000000000",
            OBL_PROJECT_DIR=str(self.work))
        if self.home:  # an empty home: no skills from the real home leak into the prompt
            (self.dir / "home").mkdir(exist_ok=True)
            e["HOME"] = str(self.dir / "home")
        e.update(self.extra_env)
        e.update(extra)
        return e

    def run(self, prompt, session=None, agent=None, scenario=None, **env):
        cmd = [str(self.obl), "run", "--standalone", "--auto", "--format", "json"]
        if session:
            cmd += ["--session", session]
        if agent:
            cmd += ["--agent", agent]
        cmd.append(prompt)
        if scenario:
            env.setdefault("STUB_SCENARIO_UNUSED", scenario)
        r = subprocess.run(cmd, cwd=self.work, env=self.env(**env), capture_output=True, text=True, timeout=120)
        events = []
        for l in r.stdout.splitlines():
            try:
                events.append(json.loads(l))
            except ValueError:
                pass
        sid = next((e["sessionID"] for e in events if "sessionID" in e), None)
        time.sleep(0.3)
        return events, sid, r

    def requests(self):
        return chat_requests(self.stublog)

    def main_requests(self):
        return [r for r in self.requests() if not is_title(r)]

    def stop(self):
        self.stub.terminate()


# ---- long-lived server, for slash commands (`obl run` sends "/x" as plain text)
import base64
import re
import urllib.error
import urllib.request


class Server:
    def __init__(self, case, **env):
        self.case = case
        self.port = 40000 + (os.getpid() + sum(map(ord, case.dir.name))) % 20000
        self.p = subprocess.Popen([str(case.obl), "serve", "--hostname", "127.0.0.1", "--port", str(self.port)], cwd=case.work,
                                  env=case.env(**env), stdout=open(case.dir / "serve.out", "w"), stderr=subprocess.STDOUT)
        procs.append(self.p)
        self.base = f"http://127.0.0.1:{self.port}"
        self.auth = {}
        for _ in range(40):
            m = re.search(r"server password (\S+)", (case.dir / "serve.out").read_text())
            if m:
                self.auth["authorization"] = "Basic " + base64.b64encode(f"obl:{m.group(1)}".encode()).decode()
                break
            time.sleep(0.25)
        self.up = False
        for _ in range(80):
            time.sleep(0.25)
            try:
                if self.http("GET", "/api/session")[0] == 200:
                    self.up = True
                    break
            except Exception:
                pass

    def http(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"content-type": "application/json", **self.auth})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def new_session(self):
        st, body = self.http("POST", "/api/session", {"location": {"directory": str(self.case.work)}})
        return json.loads(body)["data"]["id"]

    def command(self, sid, name, text=""):
        return self.http("POST", f"/api/session/{sid}/command", {"name": name, "text": text})

    def stop(self):
        self.p.terminate()
