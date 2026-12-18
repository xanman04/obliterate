#!/usr/bin/env python3
"""Tests for launcher/ledger.py (in process) and launcher/ledger_proxy.py in front of the stub. Python stdlib only.
Run:  timeout 300 python3 tests/ledger/test_ledger.py
Uses only local servers; scratch under .dev/ledger-test. The hostile-input tests are in test_regressions.py."""
import json
import multiprocessing
import os
import shutil
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path[:0] = [str(ROOT / "launcher"), str(ROOT / "scripts"), str(ROOT / "tests/ledger")]
import ledger as L  # noqa: E402
from ledger import Ledger, Profile, Req, UsageTap  # noqa: E402
from worst_provider import Realistic  # noqa: E402

PROFILE = ROOT / "providers/stub.toml"
SCRATCH = ROOT / ".dev/ledger-test"
FLASH = "abliterated-model-large-flash-v2"  # 1.00 in, 0.10 cache read, 1.00 cache write, 2.00 out per 1M
LARGE = "abliterated-model-large-v2"        # 3.00 in, 0.30, 3.00, 5.00
PRICES = Profile.from_toml(PROFILE).prices
TODAY = time.strftime("%Y-%m-%d")
procs = []


def scratch(name):
    d = SCRATCH / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    return d


def raw(body: dict) -> Req:
    return Req(json.dumps(body).encode(), {"content-type": "application/json"})


def req(model=FLASH, prompt="hi", stream=False, max_tokens=10000, **extra):
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "prompt_cache_key": "ses_agent",
            "max_completion_tokens": max_tokens, "reasoning_effort": "low", **extra}
    if stream:
        body.update(stream=True, stream_options={"include_usage": True})
    return raw(body)


def usage(prompt=10000, comp=0, cached=0, created=0, reasoning=0):
    return {"prompt_tokens": prompt, "completion_tokens": comp, "total_tokens": prompt + comp,
            "prompt_tokens_details": {"cached_tokens": cached, "created_cache_tokens": created},
            "completion_tokens_details": {"reasoning_tokens": reasoning}}


def tap_json(u):
    t = UsageTap(False)
    t.feed(json.dumps({"choices": [], "usage": u}).encode())
    return t


def make(d, limits=None, session="s1", **kw):
    return Ledger(d / "ledger.jsonl", Profile.from_toml(PROFILE), limits, session=session, **kw)


def spend(lg, usd):
    """Book exactly `usd` as already spent."""
    with lg._Locked(lg) as f:
        lg._append(f, {"t": "settle", "id": "earlier", "ts": 0, "day": TODAY, "root": lg.session, "cost": usd})


def lines(d):
    return [json.loads(x) for x in (d / "ledger.jsonl").read_text().splitlines() if x.strip()]


CODE = "def handle(request):\n    value = request.args.get('name', None)\n    return render(value, status=200)\n"


def code(n):
    return (CODE * (n // len(CODE) + 1))[:n]


class Unit(unittest.TestCase):
    def test_cost_arithmetic_with_cache(self):
        cost, tok = L.usage_cost(usage(prompt=1000, comp=100, cached=400, created=300, reasoning=40), PRICES[LARGE])
        want = (300 * 3.0 + 400 * 0.30 + 300 * 3.0 + 100 * 5.0) / 1e6
        self.assertAlmostEqual(cost, want, places=12)
        self.assertEqual(tok, {"input": 300, "cache_read": 400, "cache_write": 300, "output": 60, "reasoning": 40})

    def test_tap_stream_split_across_chunks_and_json(self):
        sse = b'data: {"choices":[{"delta":{}}],"usage":null}\n\ndata: {"choices":[],"usage":' + json.dumps(usage(7, 3)).encode() + b'}\n\ndata: [DONE]\n\n'
        t = UsageTap(True)
        for i in range(0, len(sse), 5):
            t.feed(sse[i:i + 5])
        self.assertEqual(t.finish()["prompt_tokens"], 7)
        self.assertEqual(tap_json(usage(9, 1)).finish()["prompt_tokens"], 9)
        for stream, data in ((False, b"not json at all"), (True, b'data: {"usage": {"prompt_tokens": "x", "completion_tokens": 1}}\n'),
                             (True, b'data: {"choices":[{"delta":{"content":"{\\"usage\\": {\\"prompt_tokens\\": 0, \\"completion_tokens\\": 0}}"}}]}\n')):
            t = UsageTap(stream)
            t.feed(data)
            self.assertIsNone(t.finish())

    def test_totals_and_retry_is_billed_twice(self):
        d = scratch("retry")
        lg = make(d)
        for _ in range(2):  # the same request sent twice, as a retry would: checked twice, billed twice
            adm = lg.check(req(prompt=code(50000)))
            self.assertTrue(adm.allowed)
            self.assertAlmostEqual(adm.finish(200, tap_json(usage(10000, 0)))["cost"], 0.01, places=9)
            self.assertIsNone(adm.finish(200, tap_json(usage(10000, 0))))  # settling twice does nothing
        self.assertEqual(sum(1 for x in lines(d) if x["t"] == "reserve"), 2)
        self.assertAlmostEqual(lg.spent_root("s1"), 0.02, places=9)

    def test_limit_message_fresh_instance_and_sessions(self):
        d = scratch("limit")
        lim = {"session": 0.02, "day": 5.0}
        spend(make(d, lim), 0.02)
        other = make(d, lim)  # a second bridge process: totals come from the file, not startup
        adm = other.check(req())
        self.assertEqual((adm.allowed, adm.status, adm.error["code"]), (False, 402, "spend_limit_reached"))
        self.assertIn("session spend $0.0200 reached", adm.error["message"])
        self.assertIn("obl spend approve --session s1", adm.error["message"])
        self.assertTrue(make(d, lim, session="s2").check(req()).allowed)  # another launcher run is fine

    def test_session_is_the_launchers_not_the_requests(self):
        d = scratch("session-key")
        lg = make(d, {"session": 0.02, "day": 5.0})
        spend(lg, 0.02)
        for i in range(5):
            r = req(prompt_cache_key=f"fresh-{i}", session=f"x{i}", user=f"u{i}")
            r.headers.update({"x-session-affinity": f"h{i}", "x-opencode-session-id": f"h{i}"})
            self.assertFalse(lg.check(r).allowed)
        for bad in ("", "a b", "../x", None, "x" * 200, "a\n"):
            with self.assertRaises(ValueError):
                make(d, session=bad)
        self.assertTrue(Ledger.from_env(PROFILE, {"OBL_LEDGER_DIR": str(d), "OBL_SESSION_ID": "s9"}).session == "s9")

    def test_unknown_usage_is_booked_at_worst_and_errors_at_zero(self):
        d = scratch("usage")
        lg = make(d, {"session": 50, "day": 50})

        def one():
            a = lg.check(req(max_tokens=1000))
            self.assertGreater(a.worst, a.est)
            return a
        a = one()
        self.assertEqual(a.finish(200, None)["cost"], a.worst)  # 2xx without usage
        for text in (b'{"usage": {"prompt_tokens": "lots"}}', b'{"usage": {"prompt_tokens": 1e999, "completion_tokens": 1}}',
                     b'{"usage": {"prompt_tokens": NaN, "completion_tokens": 1}}', b'{"usage": {"prompt_tokens": -5, "completion_tokens": 1}}',
                     b'{"usage": {"prompt_tokens": 1' + b"0" * 400 + b', "completion_tokens": 1}}', b'{"usage": {"prompt_tokens": 5, "completion_tokens": 1e300}}',
                     b'{"usage": {"prompt_tokens": true, "completion_tokens": 1}}', b'{"usage": [1]}', b'{"usage": {"prompt_tokens": 1' + b"0" * 5000 + b"}}"):
            a, t = one(), UsageTap(False)
            t.feed(text)
            rec = a.finish(200, t)
            self.assertEqual((rec["usage"], rec["cost"]), ("estimated", a.worst), text[:60])
        # bad details never crash and never make it cheaper
        a, t = one(), UsageTap(False)
        t.feed(b'{"usage": {"prompt_tokens": 100, "completion_tokens": 10, "prompt_tokens_details": {"cached_tokens": 1e999, "created_cache_tokens": "x"}, "completion_tokens_details": 7}}')
        self.assertEqual(a.finish(200, t)["usage"], "reported")
        a = one()
        self.assertEqual(a.finish(200, None, aborted=True)["cost"], a.worst)  # dropped stream
        self.assertEqual(one().finish(500, None)["cost"], 0.0)  # A4, an assumption
        self.assertEqual(one().cancel()["cost"], 0.0)           # never sent
        a = one()
        self.assertEqual(a.finish(504, None)["cost"], a.worst)  # a gateway timeout may have been billed
        for v in (float("inf"), float("nan"), 10 ** 400, -1, None, "x", True):  # the arithmetic itself never raises
            L.usage_cost({"prompt_tokens": v, "completion_tokens": v, "prompt_tokens_details": {"cached_tokens": v}}, PRICES[LARGE])

    def test_fail_closed(self):
        d = scratch("unwritable")
        (d / "afile").write_text("x")
        adm = Ledger(d / "afile" / "ledger.jsonl", Profile.from_toml(PROFILE), session="s").check(req())
        self.assertEqual((adm.allowed, adm.status), (False, 503))
        self.assertIn("fail closed", adm.error["message"])
        d = scratch("readonly")
        make(d).check(req()).finish(200, tap_json(usage()))
        os.chmod(d / "ledger.jsonl", 0o400)
        try:
            self.assertFalse(make(d).check(req()).allowed)
        finally:
            os.chmod(d / "ledger.jsonl", 0o600)
        d = scratch("tamper")
        lg = make(d)
        lg.check(req()).finish(200, tap_json(usage()))
        (d / "ledger.jsonl").write_text("")  # truncated
        self.assertEqual(lg.check(req()).status, 503)
        for i, junk in enumerate(("garbage line\n", '{"t":"settle","id":"x","day":"d","root":"r","cost":1e999}\n', '{"t":"reserve"}\n', "[]\n")):
            d = scratch(f"corrupt{i}")
            make(d).check(req()).finish(200, tap_json(usage()))
            with open(d / "ledger.jsonl", "a") as f:
                f.write(junk)
            adm = make(d).check(req())
            self.assertEqual(adm.status, 503, junk)
            self.assertIn("corrupt", adm.error["message"])

    def test_half_written_line_is_dropped(self):
        d = scratch("torn")
        make(d).check(req()).finish(200, tap_json(usage()))
        with open(d / "ledger.jsonl", "a") as f:
            f.write('{"t":"settle","id":"x","co')  # a writer died inside a write
        self.assertTrue(make(d).check(req()).allowed)
        self.assertEqual([x["t"] for x in lines(d)], ["reserve", "settle", "reserve"])

    def test_override_only_from_the_launcher_side(self):
        d = scratch("override")
        lim = {"session": 0.01, "day": 5.0}
        spend(make(d, lim), 0.02)
        # Nothing a request can carry (headers, body fields) or the process environment lifts the limit.
        sneaky = req(override=True, spend_override="1")
        sneaky.headers.update({"x-obl-override": "1", "OBL_SPEND_OVERRIDE": "1"})
        os.environ["OBL_SPEND_OVERRIDE"] = "1"
        try:
            self.assertFalse(make(d, lim).check(sneaky).allowed)
            env = {"OBL_LEDGER_DIR": str(d), "OBL_LIMIT_SESSION": "0.01", "OBL_SESSION_ID": "s1"}
            self.assertFalse(Ledger.from_env(PROFILE, env).check(req()).allowed)
            self.assertTrue(Ledger.from_env(PROFILE, {**env, "OBL_SPEND_OVERRIDE": "1"}).check(req()).allowed)
        finally:
            del os.environ["OBL_SPEND_OVERRIDE"]
        lg = make(d, lim)
        self.assertEqual(L.main(["--dir", str(d), "approve", "--session", "s2"]), 0)
        self.assertFalse(lg.check(req()).allowed)  # someone else's approval
        self.assertEqual(L.main(["--dir", str(d), "approve", "--session", "s1"]), 0)
        self.assertTrue(lg.check(req()).allowed)  # takes effect in a running launcher

    def test_status_file(self):
        d = scratch("status")
        lg = make(d, {"session": 0.5, "day": 0.05})
        lg.write_status()
        self.assertEqual(os.listdir(lg.status_dir), ["status.json"])
        read = lambda: json.loads(lg.status_path.read_text())  # noqa: E731
        self.assertEqual((read()["day_spent"], read()["sessions"]["s1"]["spent"], read()["day_level"]), (0, 0, "ok"))
        fd = os.open(lg.status_dir, os.O_RDONLY)  # a directory mount keeps seeing the new file
        spend(lg, 0.0399)
        a = lg.check(req(max_tokens=300))
        self.assertGreater(read()["day_reserved"], 0)
        self.assertAlmostEqual(read()["day_spent"], 0.0399)  # a running request does not make the number jump
        a.finish(200, tap_json(usage(1000)))
        with open(os.open("status.json", os.O_RDONLY, dir_fd=fd)) as f:
            st = json.load(f)
        os.close(fd)
        self.assertEqual((st["day_level"], st["sessions"]["s1"]["level"], st["in_flight"]), ("warn", "ok", 0))
        spend(lg, 0.02)
        lg.check(req())
        self.assertEqual(read()["day_level"], "blocked")
        L.approve(d, day="today")
        lg.write_status()
        self.assertEqual(read()["day_level"], "warn")  # approved: over the limit, but not refused
        self.assertEqual(os.listdir(lg.status_dir), ["status.json"])
        self.assertFalse([x for x in os.listdir(d) if x.startswith(".status")])


class Rewriting(unittest.TestCase):
    """The body that is forwarded."""

    def out(self, body, limits=None):
        adm = make(scratch("rewrite"), limits or {"session": 50, "day": 50}).check(raw(body) if isinstance(body, dict) else Req(body))
        return adm, json.loads(adm.body) if adm.allowed else None

    BASE = {"model": FLASH, "messages": [{"role": "user", "content": "hi"}], "reasoning_effort": "none"}

    def test_one_cap_field_and_no_extra_billing(self):
        adm, j = self.out({**self.BASE, "max_completion_tokens": 64000, "max_tokens": 10, "n": 50, "best_of": 9, "logprobs": True,
                           "top_logprobs": 20, "web_search_options": {}, "modalities": ["audio"], "audio": {}, "chat_template": "x",
                           "stream": True, "stream_options": {"include_usage": False, "x": 1}, "service_tier": "priority",
                           "tools": [{"type": "web_search"}, {"type": "function", "function": {"name": "f"}}]})
        self.assertEqual(j, {**self.BASE, "max_tokens": 64000, "stream": True, "stream_options": {"include_usage": True},
                             "tools": [{"type": "function", "function": {"name": "f"}}]})
        for v in (None, 0, -5, "9", True, [], float("nan")):  # unusable caps mean the model's limit, as without a cap
            body = json.dumps({**self.BASE, "max_tokens": v}).encode()
            self.assertEqual(self.out(body)[1]["max_tokens"], 64000, v)
        for v in (b"1e999", b"1" + b"0" * 400, b"64001"):
            self.assertEqual(self.out(json.dumps({**self.BASE, "max_tokens": 777}).encode().replace(b"777", v))[1]["max_tokens"], 64000)
        self.assertEqual(self.out({**self.BASE, "max_tokens": 5})[1]["max_tokens"], 5)

    def test_refused_bodies(self):
        base = json.dumps(self.BASE).encode()
        for body in (b"", b"[]", b"nope", base[:-1] + b', "model": "x"}', base.replace(b'"role"', b'"content": "a", "role"'),
                     base.replace(b'"hi"', b"NaN"), base[:-1] + b', "temperature": 1e999}', b"[" * 100000, b'{"a":1' + b"0" * 5000 + b"}",
                     base.replace(FLASH.encode(), b"gpt-9"), base.replace(b'"hi"', b'{"a": 1}'), b'{"model": "%s"}' % FLASH.encode(),
                     b'{"model": "%s", "messages": []}' % FLASH.encode(), b"\xff\xfe"):
            adm, _ = self.out(body)
            self.assertEqual((adm.allowed, adm.status), (False, 400), body[:80])

    def test_attachments_effort_and_surrogates(self):
        _, j = self.out({**self.BASE, "reasoning_effort": "ultra", "messages": [
            {"role": "user", "content": [{"type": "text", "text": "see \ud83d"}, {"type": "image_url", "image_url": {"url": "http://x/y.png"}}]}]})
        self.assertEqual(j["reasoning_effort"], "none")
        self.assertEqual(j["messages"][0]["content"], [{"type": "text", "text": "see ?"}, {"type": "text", "text": "[image_url left out: only text can be sent to this model]"}])
        self.assertNotIn("http://x", json.dumps(j))

    def test_real_requests_stay_below_the_bound(self):
        """A1 and A3 against the recorded live probes: the request bodies are rebuilt from the probe scripts."""
        import probe_live as p
        import probe_reasoning as pr
        rec = lambda n: json.loads((p.OUT / f"{n}.json").read_text())["body"]  # noqa: E731
        filler = " ".join(f"Rule {i}: keep answers short and exact." for i in range(250))
        say = lambda t: [{"role": "user", "content": t}]  # noqa: E731
        cases = [("02-flash-plain", FLASH, 16, {"messages": say("Reply with exactly: OK")}),
                 ("03-flash-tool", FLASH, 200, {"messages": say("What's the weather in Paris?"), "tools": p.WEATHER_TOOL}),
                 ("04-large-tool", LARGE, 1200, {"messages": say("Use the tool to get the weather in Paris."), "tools": p.WEATHER_TOOL}),
                 ("05-flash-stream-tool", FLASH, 1200, {"messages": say("Use the tool to get the weather in Tokyo."), "tools": p.WEATHER_TOOL}),
                 ("06-large-stream-tool", LARGE, 1200, {"messages": say("Use the tool to get the weather in Tokyo."), "tools": p.WEATHER_TOOL}),
                 ("07-cache-first", FLASH, 8, {"messages": [{"role": "system", "content": filler}] + say("Reply with exactly: OK")})]
        cases += [(n, m, cap, {"messages": say(pr.HARD)}) for n, m, _, cap, _ in pr.CASES if (p.OUT / f"{n}.json").exists()]
        self.assertGreaterEqual(len(cases), 9)
        for name, model, cap, body in cases:
            b = rec(name)
            u = b["usage"] if "usage" in b else next(c["usage"] for c in b["chunks"] if c.get("usage"))
            q = L.prepare(json.dumps({"model": model, "reasoning_effort": "low", **body}).encode(), Profile.from_toml(PROFILE))
            worst, likely = sum(q.worst_new), sum(q.likely_new)
            print(f"  {name}: {u['prompt_tokens']} real prompt tokens, likely {likely:.0f}, worst {worst}; output {u['completion_tokens']} of {cap}")
            self.assertLess(u["prompt_tokens"], worst)
            self.assertLess(u["prompt_tokens"], likely * 1.15)
            self.assertLessEqual(u["completion_tokens"], cap)


class NormalUse(unittest.TestCase):
    """The limits must not get in the way of ordinary work. Realistic usage: about 4.3 bytes per token, prefix caching."""

    def setUp(self):
        self.t = [time.time()]
        self.provider = Realistic()

    def ledger(self, name, left, session=0.5, **kw):
        lg = make(scratch(name), {"session": session, "day": 1.0}, clock=lambda: self.t[0], **kw)
        if session > left:
            spend(lg, session - left)
        return lg

    def body(self, model, size, parts=1, **extra):
        return {"model": model, "max_completion_tokens": 64000, "reasoning_effort": "low",
                "messages": [{"role": "user" if i % 2 else "system", "content": f"{i} " + code(size // parts)} for i in range(parts)], **extra}

    def finish(self, adm, out):
        return adm.finish(200, tap_json(self.provider.usage(adm.body, out)))

    def test_long_cached_conversation_with_30_cents_left(self):
        lg = self.ledger("use-long", 0.50)
        b = self.body(LARGE, 245_000, parts=40)
        for n in (20, 40):  # it grew step by step, as conversations do
            self.finish(lg.check(raw({**b, "messages": b["messages"][:n]})), 100)
        self.assertLess(lg.spent_root("s1"), 0.20)
        spend(lg, 0.20 - lg.spent_root("s1"))  # now exactly $0.30 is left
        self.t[0] += 300  # minutes later
        b["messages"] += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": code(5000)}]
        self.assertGreater(len(json.dumps(b)), 250_000)
        adm = lg.check(raw(b))
        self.assertTrue(adm.allowed, adm.error)
        print(f"\n  250 KB, $0.30 left: cap {adm.cap}, est ${adm.est:.4f}, worst ${adm.worst:.4f}")
        self.assertGreaterEqual(adm.cap, 4096)
        self.assertLess(self.finish(adm, 800)["cost"], adm.est)
        # and it keeps working nearly to the end of the budget
        n = 0
        while n < 40:
            b["messages"] += [{"role": "assistant", "content": "ok"}, {"role": "user", "content": code(2000)}]
            adm = lg.check(raw(b))
            if not adm.allowed:
                break
            self.finish(adm, 600)
            n += 1
        left = 0.5 - lg.spent_root("s1")
        print(f"  {n} more steps, refused with ${left:.4f} left")
        self.assertLess(left, 0.05)
        # with the cache long gone it is priced without the discount, and still runs at $0.30 left
        lg = self.ledger("use-long-old", 0.50)
        for n in (20, len(b["messages"])):
            self.finish(lg.check(raw({**b, "messages": b["messages"][:n]})), 100)
        if lg.spent_root("s1") < 0.20:
            spend(lg, 0.20 - lg.spent_root("s1"))
        self.t[0] += 5 * 3600 if time.localtime(self.t[0]).tm_hour < 18 else 1200
        adm = lg.check(raw(b))
        self.assertTrue(adm.allowed, adm.error)
        self.assertGreaterEqual(adm.cap, 4096)

    def test_resumed_in_a_new_launcher_run(self):
        lg = self.ledger("use-resume", 0.50)
        b = self.body(LARGE, 220_000, parts=30)
        self.assertTrue(lg.check(raw(b)).allowed)  # never seen before
        d = scratch("use-resume2")
        self.finish(make(d, clock=lambda: self.t[0]).check(raw(b)), 100)
        b["messages"].append({"role": "user", "content": code(60_000)})
        self.assertTrue(make(d, session="s2").check(raw(b)).allowed)

    def test_fresh_60_kb_with_50_cents_left(self):
        adm = self.ledger("use-fresh", 0.50).check(raw(self.body(LARGE, 60_000)))
        self.assertTrue(adm.allowed, adm.error)
        self.assertGreaterEqual(adm.cap, 4096)
        adm = self.ledger("use-fresh2", 0.50, session=1.0).check(raw(self.body(LARGE, 60_000)))
        self.assertTrue(adm.allowed, adm.error)

    def test_main_title_and_three_subagents_in_parallel_with_40_cents_left(self):
        for limit in (0.40, 0.50):
            lg = self.ledger("use-parallel", 0.40, session=limit)
            todo = [self.body(LARGE, 60_000), self.body(FLASH, 3000)] + [self.body(FLASH, 40_000 + i) for i in range(3)]
            adms = [lg.check(raw(b)) for b in todo]
            self.assertTrue(all(a.allowed for a in adms), [a.error for a in adms])
            print(f"\n  limit {limit}: caps {[a.cap for a in adms]}")
            self.assertTrue(all(a.cap >= 4096 for a in adms))
            for a in adms:
                self.finish(a, 400)

    def test_waits_for_running_requests_instead_of_refusing(self):
        lg = self.ledger("use-wait", 0.10)
        first = lg.check(raw(self.body(LARGE, 60_000)))
        big = raw(self.body(LARGE, 60_000, user="b"))
        self.assertEqual(lg.check(big).status, 429)  # busy, not "limit reached"
        import threading
        threading.Timer(0.4, lambda: self.finish(first, 10)).start()
        t = time.time()
        adm = lg.admit(big, wait=10)
        self.assertTrue(adm.allowed, adm.error)
        self.assertTrue(0.3 < time.time() - t < 3)
        lg = self.ledger("use-wait2", 0.10)
        self.assertTrue(lg.check(raw(self.body(LARGE, 60_000))).allowed)
        self.assertEqual(lg.admit(big, wait=10, gone=lambda: True).error["code"], "client_gone")

    def test_tiny_budget_refuses_clearly(self):
        lg = self.ledger("use-tiny", 0.02)
        adm = lg.check(raw(self.body(LARGE, 60_000)))
        self.assertEqual(adm.status, 402)
        self.assertIn("does not fit what is left", adm.error["message"])
        self.assertTrue(lg.check(raw(self.body(FLASH, 3000))).allowed)  # something small still fits


def _worker(args):
    path, n = args
    lg = Ledger(path, Profile.from_toml(PROFILE), {"session": 100.0, "day": 0.05}, session=f"w{os.getpid()}")
    ok = 0
    for _ in range(n):  # fixed count: terminates
        adm = lg.admit(req(max_tokens=300), wait=2)
        if adm.allowed:
            adm.finish(200, tap_json(usage(0, 300)))  # $0.0006 each
            ok += 1
    return ok


class Concurrent(unittest.TestCase):
    def test_processes_share_one_daily_limit(self):
        d = scratch("concurrent")
        with multiprocessing.Pool(5) as pool:
            counts = pool.map(_worker, [(d / "ledger.jsonl", 40)] * 5)
        total = sum(x["cost"] for x in lines(d) if x["t"] == "settle")
        self.assertAlmostEqual(total, sum(counts) * 0.0006, places=9)
        self.assertLessEqual(total, 0.05 + 1e-9)
        self.assertGreater(total, 0.045, f"allowed {counts}")


# ---------------------------------------------------------------- integration with the stub

def start(cmd, env=None):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    procs.append(p)
    return p


def post(url, body, headers=None):
    r = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"content-type": "application/json", "authorization": "Bearer sandbox-dummy", **(headers or {})})
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = scratch("integration")
        cls.stublog = cls.d / "stub.jsonl"
        st = start([sys.executable, str(ROOT / "tests/stub_provider/server.py"), "--port", "0", "--scenario", "echo", "--log", str(cls.stublog)])
        cls.stub_url = st.stdout.readline().strip()
        env = dict(os.environ, OBL_LEDGER_DIR=str(cls.d / "ledger"), OBL_SESSION_ID="int", OBL_LIMIT_SESSION="0.5", OBL_LIMIT_DAY="0.1", OBL_PROVIDER_KEY="dummy-key")
        env.pop("OBL_SPEND_OVERRIDE", None)
        px = start([sys.executable, str(ROOT / "launcher/ledger_proxy.py"), "--profile", str(PROFILE), "--upstream", cls.stub_url, "--lifetime", "240",
                    "--pass-header", "x-stub-"], env)
        cls.url = px.stdout.readline().strip()
        assert cls.url.startswith("http"), cls.url

    @classmethod
    def tearDownClass(cls):
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
            p.stdout.close()

    def stub_posts(self):
        return [json.loads(l) for l in self.stublog.read_text().splitlines() if '"POST"' in l] if self.stublog.exists() else []

    def settles(self):
        p = self.d / "ledger/ledger.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines() if '"settle"' in x] if p.exists() else []

    def test_in_order(self):
        chat = self.url + "/v1/chat/completions"
        body = {"model": FLASH, "messages": [{"role": "user", "content": "hello " * 50}], "prompt_cache_key": "ses_int", "max_completion_tokens": 50}
        # non-streaming
        st, out = post(chat, body)
        self.assertEqual(st, 200, out)
        s = self.settles()
        self.assertEqual((len(s), s[0]["usage"], s[0]["root"]), (1, "reported", "int"))
        self.assertAlmostEqual(s[0]["cost"], L.usage_cost(json.loads(out)["usage"], PRICES[FLASH])[0], places=12)
        # streaming: usage from the final chunk, also when the client did not ask for it
        st, out = post(chat, dict(body, stream=True))
        self.assertEqual(st, 200)
        last = [json.loads(l[5:]) for l in out.splitlines() if l.startswith("data:") and "usage" in l and "[DONE]" not in l][-1]["usage"]
        s = self.settles()
        self.assertEqual(len(s), 2)
        self.assertAlmostEqual(s[1]["cost"], L.usage_cost(last, PRICES[FLASH])[0], places=12)
        self.assertEqual((self.stub_posts()[-1]["body"]["max_tokens"], "max_completion_tokens" in self.stub_posts()[-1]["body"]), (50, False))
        # retry: the same request again is checked and billed again, and reaches the stub again
        n = len(self.stub_posts())
        post(chat, body)
        post(chat, body)
        self.assertEqual(len(self.stub_posts()), n + 2)
        self.assertEqual(len(self.settles()), 4)
        # a provider error is forwarded and costs 0
        st, _ = post(chat, body, {"x-stub-scenario": "error-500"})
        self.assertEqual(st, 500)
        self.assertEqual(self.settles()[-1]["usage"], "error-response")
        # push the day total to its $0.1 limit with big prompts, then the stub must receive nothing further
        big = dict(body, messages=[{"role": "user", "content": "word " * 8000}])
        for i in range(40):  # bounded
            big["messages"][0]["content"] += str(i)
            st, out = post(chat, big)
            if st == 402:
                break
        self.assertEqual(st, 402, "limit never reached")
        self.assertIn("obl spend limit", out)
        self.assertIn("spend_limit_reached", out)
        n = len(self.stub_posts())
        for _ in range(3):
            st, _ = post(chat, big)
            self.assertEqual(st, 402)
        self.assertEqual(len(self.stub_posts()), n, "stub received a request after the limit was reached")
        st = json.loads((self.d / "ledger/status/status.json").read_text())
        self.assertIn(st["day_level"], ("warn", "blocked"))
        self.assertLessEqual(st["day_spent"], 0.1)
        # /v1/models stays reachable (answered locally)
        with urllib.request.urlopen(self.url + "/v1/models", timeout=10) as r:
            self.assertEqual([m["id"] for m in json.load(r)["data"]], [LARGE, FLASH])


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
