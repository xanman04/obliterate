#!/usr/bin/env python3
"""obl-meter tests: patched obl, headless, against tests/stub_provider. Python stdlib only.
Run via tests/meter/run.sh (for example under `timeout 580`). Scratch space: .dev/meter-test (recreated each run)."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import tomllib
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OBL = ROOT / "upstream/packages/cli/dist/cli-linux-x64/bin/obl"
SCRATCH = ROOT / ".dev/meter-test"
PROFILE = tomllib.loads((ROOT / "providers/stub.toml").read_text())
PRICES = {m: v["cost"] for m, v in PROFILE["models"].items()}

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
        print(f"FAIL {name} {detail}")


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


def start_stub(case: Path, scenario: str):
    log = case / "stub-requests.jsonl"
    out = case / "stub.out"
    p = subprocess.Popen(
        [sys.executable, str(ROOT / "tests/stub_provider/server.py"), "--port", "0", "--scenario", scenario, "--log", str(log)],
        stdout=open(out, "w"), stderr=subprocess.STDOUT)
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


class Case:
    """An isolated config/data dir plus a stub."""

    def __init__(self, name, scenario="echo", limits=None):
        self.dir = SCRATCH / name
        shutil.rmtree(self.dir, ignore_errors=True)
        for d in ("config", "data", "state", "cache", "work"):
            (self.dir / d).mkdir(parents=True)
        self.stub, url, self.stublog = start_stub(self.dir, scenario)
        cfg = subprocess.run([str(ROOT / "scripts/gen-config"), "stub", "--base-url", url], capture_output=True, text=True, check=True).stdout
        cfg = json.loads(cfg)
        if limits:
            cfg["_obl"]["limits"] = limits
        (self.dir / "config/opencode.jsonc").write_text(json.dumps(cfg))
        subprocess.run([str(ROOT / "scripts/make-bundle.sh"), str(self.dir / "bundle")], check=True, capture_output=True)
        self.meter_log = self.dir / "data/obl/meter/usage.jsonl"

    def env(self, **extra):
        e = dict(os.environ)
        for k in ("OBL_SPEND_OVERRIDE", "OBL_LIMIT_SESSION", "OBL_LIMIT_DAY", "OBL_METER_DIR"):
            e.pop(k, None)
        e.update(
            PATH=f"{Path.home()}/.bun/bin:" + e["PATH"],
            OPENCODE_CONFIG_DIR=str(self.dir / "config"), XDG_DATA_HOME=str(self.dir / "data"),
            XDG_STATE_HOME=str(self.dir / "state"), XDG_CACHE_HOME=str(self.dir / "cache"),
            XDG_CONFIG_HOME=str(self.dir / "xdgconf"),
            OPENCODE_DISABLE_CLAUDE_CODE="1", OPENCODE_DISABLE_MODELS_FETCH="1", STUB_API_KEY="dummy",
            OBL_BUNDLE_DIR=str(self.dir / "bundle"))
        e.update(extra)
        return e

    def run(self, prompt, session=None, agent=None, **env):
        cmd = [str(OBL), "run", "--standalone", "--auto", "--format", "json"]
        if session:
            cmd += ["--session", session]
        if agent:
            cmd += ["--agent", agent]
        cmd.append(prompt)
        r = subprocess.run(cmd, cwd=self.dir / "work", env=self.env(**env), capture_output=True, text=True, timeout=90)
        events = []
        for l in r.stdout.splitlines():
            try:
                events.append(json.loads(l))
            except ValueError:
                pass
        sid = next((e["sessionID"] for e in events if "sessionID" in e), None)
        return events, sid, r

    def usage(self):
        if not self.meter_log.exists():
            return []
        rows = [json.loads(l) for l in self.meter_log.read_text().splitlines() if l.strip()]
        return [r for r in rows if r["type"] == "usage"]

    def stop(self):
        self.stub.terminate()


def expected_cost(model, t):
    p = PRICES[model.split("/")[1].split("#")[0]]
    return (t["input"] * p["input"] + (t["output"] + t["reasoning"]) * p["output"]
            + t["cache_read"] * p["cache_read"] + t["cache_write"] * p["cache_write"]) / 1e6


def errors(events):
    return [e for e in events if e.get("type") == "error"]


def test_log_and_arithmetic():
    c = Case("log")
    events, sid, r = c.run("hello meter")
    time.sleep(0.5)
    rows = c.usage()
    check("log: has entries", len(rows) >= 1, r.stderr[-300:])
    steps = [x for x in rows if x["source"] == "step"]
    check("log: one step entry for the run", len(steps) == 1, str(rows))
    # The title request is made after the answer; `obl run` can exit before its usage event arrives (a known gap,
    # see docs/meter-and-roles.md). The title is checked in the long-lived server test below.
    for x in rows:
        check(f"cost arithmetic {x['source']} {x['model']}", abs(x["cost"] - expected_cost(x["model"], x["tokens"])) < 1e-9,
              f"{x['cost']} vs {expected_cost(x['model'], x['tokens'])}")
    if steps:
        s = steps[0]
        check("step: root == session, agent main, local day", s["root"] == s["session"] == sid and s["agent"] == "main"
              and s["day"] == time.strftime("%Y-%m-%d", time.localtime(s["t"] / 1000)), str(s))
        check("step: model is the main model with variant", s["model"] == "stub/abliterated-model-large-v2#low", s["model"])
        fin = [e for e in events if e.get("type") == "step_finish"]
        check("step cost equals the cost obl reports", fin and abs(fin[0]["part"]["cost"] - s["cost"]) < 1e-9, str(fin[:1]))
        check("tokens recorded", s["tokens"]["input"] > 0 and s["tokens"]["output"] > 0, str(s["tokens"]))
    t = [x for x in rows if x["source"] == "title"]
    if t:
        check("title uses the utility model", t[0]["model"].startswith("stub/abliterated-model-large-flash-v2"), t[0]["model"])
    check("no meter data written under real home", not (Path.home() / ".local/share/obl/meter").exists())  # obl itself keeps projects and logs in the parent
    c.stop()
    return c


def test_session_block_and_override():
    c = Case("block", limits={"session": 0.01, "day": 5.0})
    events, sid, r = c.run("first")
    check("block: first request allowed", not errors(events) and sid, str(errors(events)))
    time.sleep(0.5)
    n1 = len(chat_requests(c.stublog))
    spent = sum(x["cost"] for x in c.usage())
    check("block: first run exceeded the tiny limit", spent >= 0.01, str(spent))
    check("block: warning line logged", any(json.loads(l)["type"] == "warn" for l in c.meter_log.read_text().splitlines()))
    events, sid2, r = c.run("second", session=sid)
    n2 = len(chat_requests(c.stublog))
    errs = errors(events)
    msg = errs[0]["error"]["message"] if errs else ""
    check("block: second request blocked with a clear message", "obl-meter: request blocked" in msg and "OBL_SPEND_OVERRIDE" in msg
          and "/cost override" in msg and "OBL_LIMIT_SESSION" in msg, msg[:300])
    check("block: stub received no further request", n2 == n1, f"{n1} -> {n2}")
    # a new root session is not blocked by the session limit
    events, sid3, r = c.run("other session")
    check("block: another session is not blocked by the session limit", not errors(events) and sid3 != sid, str(errors(events))[:200])
    # env override
    n3 = len(chat_requests(c.stublog))
    events, _, r = c.run("third", session=sid, OBL_SPEND_OVERRIDE="1")
    check("override env: request goes through", not errors(events) and len(chat_requests(c.stublog)) > n3, str(errors(events))[:200])
    # env limit raise
    n4 = len(chat_requests(c.stublog))
    events, _, r = c.run("fourth", session=sid, OBL_LIMIT_SESSION="50")
    check("raised limit via env: request goes through", not errors(events) and len(chat_requests(c.stublog)) > n4, str(errors(events))[:200])
    c.stop()
    return c, sid


def test_day_block():
    c = Case("day", limits={"session": 5.0, "day": 0.01})
    events, sid, r = c.run("first")
    time.sleep(0.5)
    n1 = len(chat_requests(c.stublog))
    events, sid2, r = c.run("second, new session")
    errs = errors(events)
    msg = errs[0]["error"]["message"] if errs else ""
    check("day: a new session is blocked by the daily limit after a restart", "daily limit" in msg, msg[:300])
    check("day: stub received no further request", len(chat_requests(c.stublog)) == n1)
    c.stop()


def test_in_run_block():
    # tool scenario: step 1 calls a tool, step 2 would answer. The limit is crossed by step 1.
    c = Case("inrun", scenario="tool", limits={"session": 0.01, "day": 5.0})
    events, sid, r = c.run("use a tool")
    time.sleep(0.5)
    main_reqs = [q for q in chat_requests(c.stublog) if q["body"].get("tools")]
    errs = errors(events)
    check("in-run: second step blocked by the limit", errs and "obl-meter: request blocked" in errs[0]["error"]["message"],
          str(errs)[:200] + r.stderr[-200:])
    check("in-run: only one main request reached the stub", len(main_reqs) == 1, str(len(main_reqs)))
    c.stop()


def test_fail_safe():
    c = Case("failsafe")
    bad = c.dir / "readonly"
    bad.write_text("a file, so the meter dir cannot be created")
    events, sid, r = c.run("hello", OBL_METER_DIR=str(bad / "meter"))
    errs = errors(events)
    msg = errs[0]["error"]["message"] if errs else ""
    check("fail-safe: unusable log blocks requests", "cannot guarantee the spend limit" in msg, msg[:300])
    check("fail-safe: stub received nothing", len(chat_requests(c.stublog)) == 0)
    n = len(chat_requests(c.stublog))
    events, sid, r = c.run("hello", OBL_METER_DIR=str(bad / "meter"), OBL_SPEND_OVERRIDE="1")
    check("fail-safe: override continues unmetered", not errors(events) and len(chat_requests(c.stublog)) > n)
    c.stop()


AUTH = {}


def http(method, url, body=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"content-type": "application/json", **AUTH})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_cost_command():
    c = Case("cost", limits={"session": 0.5, "day": 1.0})
    status = c.dir / "ledger-status.json"
    status.write_text(json.dumps({"updated": time.time(), "day": "x", "limits": {"session": 0.5, "day": 1.0}, "day_spent": 0.25,
                                  "day_level": "ok", "sessions": {}, "in_flight": 0, "override": False, "corrupt_lines": 0}))
    port = 40000 + os.getpid() % 20000
    p = subprocess.Popen([str(OBL), "serve", "--hostname", "127.0.0.1", "--port", str(port)], cwd=c.dir / "work",
                         env=c.env(OBL_LEDGER_STATUS=str(status)), stdout=open(c.dir / "serve.out", "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    base = f"http://127.0.0.1:{port}"
    import base64, re
    for _ in range(40):
        m = re.search(r"server password (\S+)", (c.dir / "serve.out").read_text())
        if m:
            AUTH["authorization"] = "Basic " + base64.b64encode(f"obl:{m.group(1)}".encode()).decode()
            break
        time.sleep(0.25)
    up = False
    for _ in range(80):
        time.sleep(0.25)
        try:
            if http("GET", base + "/api/session")[0] == 200:
                up = True
                break
        except Exception:
            pass
    check("cost: serve is up", up, (c.dir / "serve.out").read_text()[-300:])
    if up:
        loc = {"directory": str(c.dir / "work")}
        st, body = http("POST", base + "/api/session", {"location": loc})
        check("cost: session created", st in (200, 201), f"{st} {body[:200]}")
        try:
            new = json.loads(body)["data"]["id"]
        except Exception:
            new = None
        if new:
            st, body = http("POST", f"{base}/api/session/{new}/prompt", {"text": "hello cost"})
            check("cost: prompt admitted", st == 200, f"{st} {body[:200]}")
            for _ in range(60):  # bounded: 15 s
                time.sleep(0.25)
                if {"step", "title"} <= {x["source"] for x in c.usage()}:
                    break
            rows = c.usage()
            check("server: step and title usage both recorded", {"step", "title"} <= {x["source"] for x in rows}, str([x["source"] for x in rows]))
            t = [x for x in rows if x["source"] == "title"]
            check("server: title cost arithmetic and utility model", t and abs(t[0]["cost"] - expected_cost(t[0]["model"], t[0]["tokens"])) < 1e-9
                  and "flash" in t[0]["model"] and t[0]["agent"] == "title", str(t))
            st, body = http("POST", f"{base}/api/session/{new}/command", {"name": "cost", "text": ""})
            print("COST COMMAND RESPONSE:", st, body[:3000])
            c.cost_response = (st, body)
            check("cost: command shows spend vs limits, hit rate, per role/model",
                  all(s in body for s in ("session", "today", "cache hit rate", "by role", "by model", "main", "abliterated-model-large-v2")),
                  f"{st} {body[:400]}")
            check("cost: shows the launcher ledger status", "ledger (authoritative" in body and "$0.2500" in body, body[:200])
            n = len(chat_requests(c.stublog))
            st, body = http("POST", f"{base}/api/session/{new}/command", {"name": "cost", "text": "override"})
            check("cost override: accepted", "override set" in body, f"{st} {body[:300]}")
            check("cost: commands made no stub request", len(chat_requests(c.stublog)) == n)
    p.terminate()
    c.stop()


def main():
    SCRATCH.mkdir(parents=True, exist_ok=True)
    if not OBL.exists():
        print("patched obl binary missing; see docs/build.md")
        return 2
    try:
        for t in (test_log_and_arithmetic, test_session_block_and_override, test_day_block, test_in_run_block,
                  test_fail_safe, test_cost_command):
            print(f"--- {t.__name__}")
            try:
                t()
            except Exception as e:
                fails.append(f"{t.__name__} raised {e!r}")
                print("FAIL", t.__name__, repr(e))
    finally:
        cleanup()
    print(f"\n{passes} passed, {len(fails)} failed")
    for f in fails:
        print("  FAILED:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
