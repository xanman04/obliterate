#!/usr/bin/env python3
"""End to end: patched obl -> ledger proxy -> stub. The second request is refused by the ledger (402) and the stub
sees nothing more. The proxy is restarted in between with a lower session limit and the same launcher session id. No obl-meter plugin is loaded (no OBL_BUNDLE_DIR): enforcement is the ledger's alone.
Run:  timeout 300 python3 tests/ledger/test_obl_e2e.py"""
import json, os, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OBL = ROOT / "upstream/packages/cli/dist/cli-linux-x64/bin/obl"
D = ROOT / ".dev/ledger-test/e2e"
shutil.rmtree(D, ignore_errors=True)
for n in ("config", "data", "state", "cache", "work", "xdgconf"):
    (D / n).mkdir(parents=True)
procs = []


def start(cmd, env=None):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    procs.append(p)
    return p


def run(prompt, session=None):
    cmd = [str(OBL), "run", "--standalone", "--auto", "--format", "json"] + (["--session", session] if session else []) + [prompt]
    env = dict(os.environ, PATH=f"{Path.home()}/.bun/bin:" + os.environ["PATH"], OPENCODE_CONFIG_DIR=str(D / "config"),
               XDG_DATA_HOME=str(D / "data"), XDG_STATE_HOME=str(D / "state"), XDG_CACHE_HOME=str(D / "cache"), XDG_CONFIG_HOME=str(D / "xdgconf"),
               OPENCODE_DISABLE_CLAUDE_CODE="1", OPENCODE_DISABLE_MODELS_FETCH="1", STUB_API_KEY="dummy")
    t = time.time()
    r = subprocess.run(cmd, cwd=D / "work", env=env, capture_output=True, text=True, timeout=120)
    ev = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
    return ev, time.time() - t


fails = []
def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name, "" if ok else detail)
    if not ok:
        fails.append(name)

try:
    stub = start([sys.executable, str(ROOT / "tests/stub_provider/server.py"), "--port", "0", "--log", str(D / "stub.jsonl")])
    stub_url = stub.stdout.readline().strip()
    env = dict(os.environ, OBL_LEDGER_DIR=str(D / "ledger"), OBL_SESSION_ID="launch-1", OBL_LIMIT_SESSION="0.5", OBL_LIMIT_DAY="5")
    env.pop("OBL_SPEND_OVERRIDE", None)

    def proxy(port, limit):
        p = start([sys.executable, str(ROOT / "launcher/ledger_proxy.py"), "--profile", str(ROOT / "providers/stub.toml"),
                   "--upstream", stub_url, "--port", str(port), "--lifetime", "200"], dict(env, OBL_LIMIT_SESSION=limit))
        return p, p.stdout.readline().strip()
    px, proxy_url = proxy(0, "0.5")
    cfg = subprocess.run([str(ROOT / "scripts/gen-config"), "stub", "--base-url", proxy_url + "/v1"], capture_output=True, text=True, check=True).stdout
    (D / "config/opencode.jsonc").write_text(cfg)
    posts = lambda: sum(1 for l in (D / "stub.jsonl").read_text().splitlines() if '"POST"' in l) if (D / "stub.jsonl").exists() else 0
    ev, _ = run("first")
    check("first run ok through the proxy", any(e["type"] == "step_finish" for e in ev) and not any(e["type"] == "error" for e in ev), str(ev[-2:]))
    time.sleep(1.5)  # title request settles
    sid = next(e["sessionID"] for e in ev if "sessionID" in e)
    led = [json.loads(l) for l in (D / "ledger/ledger.jsonl").read_text().splitlines()]
    settles = [x for x in led if x["t"] == "settle"]
    fin = next(e for e in ev if e["type"] == "step_finish")["part"]["cost"]
    check("ledger settle matches obl's reported step cost", any(abs(s["cost"] - fin) < 1e-9 and s["usage"] == "reported" for s in settles), f"{fin} {settles}")
    check("session key is the launcher's id", all(s["root"] == "launch-1" for s in settles), str([s["root"] for s in settles]))
    check("main and title were both sent with a max_tokens cap", [("max_tokens" in b, "max_completion_tokens" in b) for b in
          (json.loads(l)["body"] for l in (D / "stub.jsonl").read_text().splitlines() if '"POST"' in l)] == [(True, False)] * 2)
    n = posts()
    ev, _ = run("again", session=sid)
    check("a second run continues the session", any(e["type"] == "step_finish" for e in ev) and not any(e["type"] == "error" for e in ev), str(ev[-2:]))
    settles = [json.loads(l) for l in (D / "ledger/ledger.jsonl").read_text().splitlines() if '"settle"' in l]
    check("its prefix was recognised as cached", settles[-1]["tokens"].get("cache_read", 0) > 0, str(settles[-1]))
    px.terminate()
    px.wait(5)
    _, url = proxy(int(proxy_url.rsplit(":", 1)[1]), "0.01")
    assert url == proxy_url, url
    n = posts()
    ev, took = run("second", session=sid)
    errs = [e for e in ev if e["type"] == "error"]
    check("second run refused with the ledger's message", errs and "obl spend limit" in errs[0]["error"]["message"], str(ev[-2:]))
    check("stub received nothing further", posts() == n, f"{n} -> {posts()}")
    check("no retry storm (finished quickly)", took < 30, f"{took:.1f}s")
    print("message:", errs[0]["error"]["message"][:400] if errs else None)
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill()
sys.exit(1 if fails else 0)
