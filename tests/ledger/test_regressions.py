#!/usr/bin/env python3
"""Hostile-input and regression tests for the spend ledger and the bridge. The client side is assumed to control
everything inside the sandbox (bodies, headers, parallelism, disconnects); the provider (worst_provider.py) bills one token
per byte, nothing cached and the whole output cap, whatever it reports. The bound under test: real spend <= 1.5 x the
limit, always.
Run:  timeout 400 python3 tests/ledger/test_regressions.py"""
import http.client
import json
import os
import random
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_ledger import CODE, FLASH, LARGE, PRICES, PROFILE, TODAY, L, Ledger, code, lines, make, raw, req, scratch, spend, tap_json, usage  # noqa: E402,F401
from ledger_proxy import Bridge, Redactor  # noqa: E402
from worst_provider import WorstProvider, worst_usage  # noqa: E402

KEY = "sk-test-0123456789abcdef"
H = 1.5  # the promised bound, deliberately not read from the code under test


def true_cost(adm):
    j = json.loads(adm.body)
    return L.usage_cost(worst_usage(adm.body), PRICES[j["model"]])[0]


def chat(text="hi", model=FLASH, **extra):
    return {"model": model, "messages": [{"role": "user", "content": text}], "reasoning_effort": "low", **extra}


class Bound(unittest.TestCase):
    """The ledger alone, in process."""

    def test_parallel_flood_with_nothing_settling(self):
        for model in (FLASH, LARGE):
            for size in (10, 3000, 60_000, 200_000):
                for cap in (1, 300, 64000):
                    lg = make(scratch("flood"), {"session": 0.5, "day": 1.0})
                    adms = [a for a in (lg.check(raw(chat("!" * size, model, max_tokens=cap))) for _ in range(40)) if a.allowed]
                    total = sum(true_cost(a) for a in adms)
                    self.assertLessEqual(total, H * 0.5)
                    for a in adms:
                        a.finish(200, tap_json(worst_usage(a.body)))
                    self.assertFalse(any(x.get("over") for x in lines(lg.path.parent)))

    def test_random_request_sequences_never_pass_the_bound(self):
        """Random request kinds, models, sizes, shared prefixes, several sessions and processes' worth of ledgers, random
        outcomes (reported, aborted, no usage, lost launcher). Checked after every step against the true bill."""
        worst_seen = 0.0
        for seed in range(12):
            rnd = random.Random(seed)
            d = scratch("fuzz")
            lim = {"session": rnd.choice((0.1, 0.5)), "day": rnd.choice((0.5, 1.0))}
            lgs = {f"s{i}": make(d, lim, session=f"s{i}") for i in range(4)}
            billed = dict.fromkeys(lgs, 0.0)
            running, history = [], []
            alphabets = ("a", "!", "\u0000", '"', "\u6f22", "\U0001f600", "\ufdfa", "\U0001d160", "x y ", "\u0344")
            for _ in range(160):
                sid = rnd.choice(list(lgs))
                if running and rnd.random() < 0.45:
                    a = running.pop(rnd.randrange(len(running)))
                    how = rnd.random()
                    if how < 0.7:
                        self.assertNotIn("over", a.finish(200, tap_json(worst_usage(a.body))))
                    elif how < 0.95:
                        a.finish(200, None, aborted=how < 0.85)
                    # else: the launcher died, never settled
                    continue
                msgs = list(rnd.choice(history)) if history and rnd.random() < 0.6 else []
                for _ in range(rnd.choice((1, 1, 3, 200))):
                    m = {"role": rnd.choice(("user", "assistant", "tool")), "content": rnd.choice(alphabets) * rnd.choice((0, 5, 400, 9000))}
                    if rnd.random() < 0.2:
                        m["tool_calls"] = [{"id": "1", "type": "function", "function": {"name": "f", "arguments": json.dumps({"a": [1] * rnd.choice((1, 3000))}, separators=(",", ":"))}}]
                    if rnd.random() < 0.1:
                        m[rnd.choice(alphabets) * 50] = "extra"
                    msgs.append(m)
                    if sum(len(str(m)) for m in msgs) > 150_000:
                        break
                body = {"model": rnd.choice((FLASH, LARGE)), "messages": msgs, "max_tokens": rnd.choice((1, 256, 5000, 10 ** 30)), "n": 99,
                        "prompt_cache_key": "k" * rnd.choice((5, 255, 9000)), "stream": rnd.random() < 0.5, "junk": "j" * 5000}
                if rnd.random() < 0.3:
                    body["tools"] = [{"type": "function", "function": {"name": f"t{i}", "parameters": {"enum": ["\u6f22"] * 50}}} for i in range(rnd.choice((1, 30)))]
                a = lgs[sid].check(raw(body))
                if a.allowed:
                    billed[sid] += true_cost(a)
                    running.append(a)
                    history.append(msgs)
                for s, b in billed.items():
                    self.assertLessEqual(b, H * lim["session"] + 1e-9, (seed, s))
                self.assertLessEqual(sum(billed.values()), H * lim["day"] + 1e-9, seed)
            worst_seen = max(worst_seen, sum(billed.values()) / lim["day"], *(b / lim["session"] for b in billed.values()))
        print(f"\n  highest true spend seen: {worst_seen:.2f} x the limit")

    def test_cache_discount_cannot_be_farmed(self):
        """A conversation grown for as long as it is admitted, every step billed in full, nothing ever cached."""
        lg = make(scratch("farm"), {"session": 0.5, "day": 1.0})
        msgs, billed = [{"role": "user", "content": "!" * 20_000}], 0.0
        for i in range(200):
            a = lg.check(raw({"model": LARGE, "messages": msgs, "max_tokens": 256}))
            if not a.allowed:
                break
            billed += true_cost(a)
            u = worst_usage(a.body)
            a.finish(200, tap_json(u))
            msgs = msgs + [{"role": "user", "content": "!" * 2000}]
        self.assertLess(i, 199)
        self.assertLessEqual(billed, H * 0.5)

    def test_lost_launcher_counts_today_but_not_forever(self):
        d = scratch("lost")
        t = [time.time()]
        lim = {"session": 0.5, "day": 0.5}
        pid = os.fork()
        if pid == 0:
            try:
                make(d, lim, session="dead", clock=lambda: t[0]).check(raw(chat("x" * 50_000, LARGE)))
            finally:
                os._exit(0)
        os.waitpid(pid, 0)
        r = lines(d)[0]
        lg = make(d, lim, clock=lambda: t[0])
        lg.write_status()
        st = json.loads(lg.status_path.read_text())
        self.assertAlmostEqual(st["day_spent"], r["worst"])  # at its worst case, shown as spent
        self.assertEqual((st["sessions"]["s1"]["spent"], st["in_flight"]), (0, 0))  # a later launcher run is untouched
        adm = lg.check(raw(chat("y" * 60_000, LARGE)))
        self.assertTrue(adm.allowed or adm.status == 402)  # never "busy": nothing will release it
        spend(lg, 0.3)
        self.assertEqual(lg.check(raw(chat("y" * 60_000, LARGE))).status, 402)
        t[0] += 86400 + 3600  # the next day
        self.assertTrue(lg.check(raw(chat("y" * 300, LARGE))).allowed)
        self.assertTrue(make(d, lim, session="s2", clock=lambda: t[0]).check(raw(chat("y" * 60_000, LARGE))).allowed)

    def test_session_approval_never_lifts_day_limit(self):
        d = scratch("reg-approval")
        lim = {"session": 0.01, "day": 0.02}
        spend(make(d, lim), 0.02)
        lg = make(d, lim, session="s2")
        L.approve(d, session="s2")
        self.assertEqual(lg.check(req()).status, 402)
        L.approve(d, day="2001-01-01")
        self.assertEqual(lg.check(req()).status, 402)
        L.approve(d, day="today")
        self.assertTrue(lg.check(req()).allowed)
        self.assertFalse(make(d, {"session": 0.01, "day": 5}, session="s1").check(req()).allowed)  # a day approval leaves sessions limited
        with self.assertRaises(ValueError):
            L.approve(d, session="x\nall")

    def test_default_directory_ignores_the_environment(self):
        lg = Ledger.from_env(PROFILE, {"XDG_STATE_HOME": "/nope", "HOME": "/nope"})  # constructing it writes nothing
        self.assertTrue(str(lg.path).endswith("/.local/state/obl/ledger/ledger.jsonl"))
        self.assertNotIn("/nope", str(lg.path))

    def test_refusal_flood_does_not_grow_the_ledger(self):
        lg = make(scratch("spam"), {"session": 0.01, "day": 1})
        spend(lg, 0.02)
        for _ in range(100):
            self.assertEqual(lg.check(req()).status, 402)
        self.assertEqual(len(lines(lg.path.parent)), 2)

    def test_redactor(self):
        data = b"xx" + KEY.encode() + b"yy sk-test sk-test-01" + KEY.encode()[:9]
        for n in (1, 2, 5, 23, 24, 100):
            r = Redactor(KEY)
            out = b"".join(r.feed(data[i:i + n]) for i in range(0, len(data), n)) + r.feed(b"", end=True)
            self.assertEqual(out, data.replace(KEY.encode(), b"[key removed]"), n)


class BoundEdgeCases(unittest.TestCase):
    """Edge cases of the spend bound, in process. The ones that go through the bridge are in OverTheBridge."""

    def one(self, name, stream=True, **kw):
        lg = make(scratch(name), {"session": 50, "day": 50}, **kw)
        return lg, lg.check(raw(chat("h" * 12000, LARGE, stream=stream)))

    def test_running_usage_of_a_cut_reply_is_only_a_lower_bound(self):
        running = b'data: {"choices":[{"delta":{}}],"usage":%s}\n\n' % json.dumps(usage(9, 1)).encode()
        closing = b'data: {"choices":[],"usage":%s}\n\n' % json.dumps(usage(9, 2)).encode()
        for data, aborted, reported in ((running, True, False), (running * 3, True, False), (closing, True, True), (running + closing, True, True),
                                        (running + b"data: [DONE]\n\n", True, True), (closing + running, True, False), (running, False, False)):
            lg, a = self.one("v2-running")
            t = L.UsageTap(True)
            t.feed(data)
            r = a.finish(200, t, aborted=aborted)
            self.assertEqual((r["usage"] == "reported", "cal" in r), (reported, reported), data)
            if not reported:
                self.assertEqual(r["cost"], a.worst)
        lg, a = self.one("v2-running")  # more than the worst case already: that much at least
        t = L.UsageTap(True)
        t.feed(b'data: {"choices":[{}],"usage":{"prompt_tokens":900000,"completion_tokens":1}}\n')
        r = a.finish(200, t, aborted=True)
        self.assertGreater(r["cost"], a.worst)
        self.assertTrue(r["over"])

    def test_remembered_sizes_have_a_floor_and_are_dropped_when_wrong(self):
        lg = make(scratch("v2-cal"), {"session": 50, "day": 50})
        msgs = [{"role": "user", "content": "p" * 200_000}]
        ask = lambda m: lg.check(raw({"model": LARGE, "messages": m, "max_tokens": 256}))  # noqa: E731
        fresh = ask(msgs)
        fresh.finish(200, tap_json(usage(10_000, 1)))  # 5% of the bytes
        a = ask(msgs + [{"role": "user", "content": "x"}])
        self.assertGreaterEqual(a.worst, 200_000 / 4 * 3 / 1e6)
        self.assertLess(a.worst, fresh.worst / 3)
        a.finish(200, tap_json(usage(200_000, 256)))  # now billed at a token per byte
        self.assertTrue(lines(lg.path.parent)[-1]["over"])
        a = ask(msgs + [{"role": "user", "content": "y"}])
        self.assertGreaterEqual(a.worst, 0.6)  # nothing remembered any more: the byte bound again
        self.assertEqual(make(lg.path.parent).check(req()).status, 402)
        self.assertEqual(json.loads(lg.status_path.read_text())["over_bound"], 1)

    def test_changing_token_counts_stay_within_the_stated_factor(self):
        """A2 broken as badly as possible: the prefix is counted at almost nothing once, then billed at a token per byte."""
        for n in (50_000, 200_000):
            lg = make(scratch("v2-a2"), {"session": 0.5, "day": 1.0})
            msgs = [{"role": "user", "content": "p" * n}]
            a = lg.check(raw({"model": LARGE, "messages": msgs, "max_tokens": 1}))
            billed = a.finish(200, tap_json(usage(1, 1)))["cost"]
            for i in range(60):  # rounds of parallel requests until nothing gets in
                adms = [lg.check(raw({"model": LARGE, "messages": msgs + [{"role": "user", "content": f"{i} {k}"}], "max_tokens": 256})) for k in range(8)]
                adms = [a for a in adms if a.allowed]
                if not adms:
                    break
                for a in adms:
                    billed += true_cost(a)
                    a.finish(200, tap_json(worst_usage(a.body)))
            self.assertLess(i, 59)
            print(f"\n  token counts changing 1 -> {n}: ${billed:.2f} at a $0.50 limit")
            self.assertLessEqual(billed, 6 * 0.5)

    def test_nonsense_details_are_never_a_discount(self):
        full = 10_000 * 3 / 1e6
        for v in ("1e999", "1" + "0" * 400, "10001", "-1", "NaN", '"9"', "true", "null", "[]"):
            for k in ("cached_tokens", "created_cache_tokens"):
                lg, a = self.one("v2-details", stream=False)
                t = L.UsageTap(False)
                t.feed(('{"usage": {"prompt_tokens": 10000, "completion_tokens": 0, "prompt_tokens_details": {"%s": %s}}}' % (k, v)).encode())
                self.assertAlmostEqual(a.finish(200, t)["cost"], full, msg=(k, v))

    def test_later_unusable_usage_clears_an_earlier_one(self):
        good = b'data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":1}}\n'
        for bad in (b"1e999", b"1" + b"0" * 5000, b'"x"', b"-1", b"oops"):
            lg, a = self.one("v2-clear")
            t = L.UsageTap(True)
            t.feed(good + b'data: {"choices":[],"usage":{"prompt_tokens":%s,"completion_tokens":1}}\ndata: [DONE]\n' % bad)
            self.assertEqual(a.finish(200, t)["cost"], a.worst, bad[:10])

    def test_only_known_message_fields_are_forwarded(self):
        call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
        good = [{"role": "system", "content": "s"}, {"role": "user", "content": "u", "name": "n"},
                {"role": "assistant", "content": None, "reasoning_content": "r", "tool_calls": [call]}, {"role": "tool", "tool_call_id": "c1", "content": "out"}]
        noisy = [{**m, "audio": {"data": "x"}, "images": ["http://x"], "extra": 1, "reasoning": 5, "cache_control": {}} for m in good]
        noisy[2]["tool_calls"] = [{**call, "index": 0, "billing": 1, "function": {**call["function"], "audio": "x"}}]
        lg = make(scratch("v2-fields"), {"session": 50, "day": 50})
        for msgs in (good, noisy):
            self.assertEqual(json.loads(lg.check(raw({"model": FLASH, "messages": msgs})).body)["messages"], good)
        for bad in ({"role": "robot", "content": "x"}, {"content": "x"}, {"role": "assistant", "content": "", "tool_calls": ["x"]}):
            self.assertEqual(lg.check(raw({"model": FLASH, "messages": [bad]})).status, 400)

    def test_status_follows_approvals_and_midnight(self):
        d, t = scratch("v2-status"), [time.time()]
        read = lambda: json.loads((d / "status/status.json").read_text())  # noqa: E731
        lg = make(d, {"session": 0.5, "day": 0.5}, clock=lambda: t[0])
        spend(lg, 0.6)
        lg.write_status()
        levels = lambda: (read()["sessions"]["s1"]["level"], read()["day_level"])  # noqa: E731
        self.assertEqual(levels(), ("blocked", "blocked"))
        L.approve(d, session="s1")  # no request in between
        self.assertEqual(levels(), ("warn", "blocked"))
        make(d, {"session": 0.5, "day": 0.5}, session="s2").write_status()  # another launcher knows it too
        self.assertEqual(levels(), ("warn", "blocked"))
        L.approve(d, day="today")
        self.assertEqual(levels(), ("warn", "warn"))
        self.assertEqual(os.listdir(d / "status"), ["status.json"])
        lg.refresh()
        before = os.stat(d / "status/status.json").st_ino
        lg.refresh()
        self.assertEqual(os.stat(d / "status/status.json").st_ino, before)  # nothing changed, nothing written
        a = lg.check(req())  # runs over midnight: booked on its own day, shown on the new one
        t[0] += 86400
        lg.refresh()
        self.assertEqual((read()["day"] > TODAY, read()["day_spent"], read()["day_level"]), (True, 0, "ok"))
        a.finish(200, tap_json(usage(1000)))
        self.assertEqual((read()["day"] > TODAY, read()["day_spent"]), (True, 0))
        self.assertEqual(lines(d)[-1]["day"], TODAY)


class OverTheBridge(unittest.TestCase):
    """Through the real request handler on a unix socket."""

    def setUp(self):
        self.up, self.srv = None, None

    def tearDown(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()
            self.assertTrue(self.bridge.close(20))
        if self.up:
            self.up.close()

    def open(self, name, limits=None, delay=0.0, upstream=None, **kw):
        self.d = scratch(name)
        self.up = WorstProvider(PRICES, delay)
        self.lg = make(self.d, limits or {"session": 0.5, "day": 1.0})
        self.logged = []
        self.bridge = Bridge(self.lg, upstream or f"http://127.0.0.1:{self.up.port}", KEY, log=self.logged.append, **kw)
        # sun_path is short (108 bytes): bind with a relative name
        self.sock = os.path.relpath(self.d / "b.sock")
        self.srv = self.bridge.unix_server(self.sock)
        threading.Thread(target=self.srv.serve_forever, args=(0.05,), daemon=True).start()

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(60)
        for _ in range(300):  # a full accept queue answers EAGAIN
            try:
                s.connect(self.sock)
                break
            except BlockingIOError:
                time.sleep(0.1)
        return s

    def send(self, body, path="/v1/chat/completions", method="POST", headers=(), raw_head=None):
        s = self.connect()
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        head = raw_head or f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(data)}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
        s.sendall(head.encode() + data)
        return s

    def read(self, s):
        out = b""
        with s:
            try:
                while chunk := s.recv(65536):
                    out += chunk
            except ConnectionResetError:  # dropped: too many connections
                pass
        head, _, body = out.partition(b"\r\n\r\n")
        return (int(head.split()[1]) if head else 0), head.decode(), body

    def ask(self, body, **kw):
        return self.read(self.send(body, **kw))

    def settled(self):
        return [x for x in lines(self.d) if x["t"] == "settle"]

    def test_200_parallel_requests(self):
        """Worst-case traffic: every request dense, uncached, asking for the largest output."""
        self.open("br-flood", delay=0.05, spend_wait=1.0, slot_wait=3.0)
        before = threading.active_count()
        socks = [self.send(chat("!" * 4000 + str(i), LARGE, max_completion_tokens=64000, stream=i % 2 == 0, prompt_cache_key=f"k{i}")) for i in range(200)]
        peak = threading.active_count() - before
        codes = [self.read(s)[0] for s in socks]
        for _ in range(2):  # and again, one after the other and in parallel, until nothing gets through
            socks = [self.send(chat("!" * 100 + str(i), FLASH, max_completion_tokens=300)) for i in range(40)]
            codes += [self.read(s)[0] for s in socks]
        for i in range(60):
            codes.append(self.ask(chat("?" * 1500 + str(i), LARGE, max_tokens=1000))[0])
        print(f"\n  flood: codes { {c: codes.count(c) for c in sorted(set(codes))} }, billed ${self.up.billed:.3f} at a $0.50 limit, "
              f"{self.up.peak} at the provider at once, {peak} threads")
        self.assertLessEqual(self.up.billed, H * 0.5)
        self.assertGreater(self.up.billed, 0.3)
        self.assertLessEqual(self.up.peak, 8)
        self.assertAlmostEqual(sum(x["cost"] for x in self.settled()), self.up.billed, places=9)
        self.assertFalse(any(x.get("over") for x in self.settled()))

    def test_flood_of_aborted_and_unreported_replies(self):
        self.open("br-abort", spend_wait=0.2, drain=0.0)
        for i in range(60):
            mode = ("slow", "no-usage", "cut", "inf-usage", "huge-usage")[i % 5]
            s = self.send(chat(mode + "!" * 2000 + str(i), LARGE, stream=True, max_tokens=2000))
            if mode == "slow":
                s.recv(200)
                s.close()
            else:
                self.read(s)
        self.assertTrue(self.bridge._idle.wait_for(lambda: self.bridge._active == 0, 20) if self.bridge._idle.acquire() else False)
        self.bridge._idle.release()
        print(f"\n  aborts: billed ${self.up.billed:.3f} at a $0.50 limit, booked ${sum(x['cost'] for x in self.settled()):.3f}")
        self.assertLessEqual(self.up.billed, H * 0.5)
        self.assertGreaterEqual(sum(x["cost"] for x in self.settled()), self.up.billed - 1e-9)
        self.assertEqual(self.ask(chat("x" * 100, LARGE))[0], 402)

    def test_client_leaving_is_booked_at_the_real_price(self):
        """Esc in the UI: the reply is read to its end in the background, so it costs what it cost, not the worst case."""
        self.open("br-esc")
        s = self.send(chat("slow", LARGE, stream=True, max_tokens=500))
        s.recv(300)
        s.close()
        self.assertTrue(self.bridge.close(10))
        self.assertEqual([x["usage"] for x in self.settled()], ["reported"])
        st, _, body = self.ask(chat())
        self.assertEqual((st, b"closing" in body), (503, True))

    def test_what_is_forwarded_and_returned(self):
        self.open("br-forward")
        st, head, body = self.ask(chat("hello", max_completion_tokens=100, n=5), headers=[
            ("Authorization", "Bearer agent"), ("X-Evil", "1"), ("Accept-Encoding", "gzip"), ("x-abliteration-session-id", "ok-1"), ("x-session-affinity", "z")])
        self.assertEqual(st, 200, body)
        j, h = self.up.requests[0]
        h = {k.lower(): v for k, v in h.items()}
        self.assertEqual((j["max_tokens"], "n" in j, "max_completion_tokens" in j), (100, False, False))
        self.assertEqual(set(h), {"host", "accept-encoding", "content-length", "content-type", "accept", "user-agent", "connection", "authorization", "x-abliteration-session-id"})
        self.assertEqual((h["authorization"], h["accept-encoding"]), ("Bearer " + KEY, "identity"))
        self.assertNotIn("org_secret", head)
        # the key never comes back, and never reaches the ledger, the log or a repr
        for text, want in (("echo-key", 400), ("bad-key", 401)):
            st, head, body = self.ask(chat(text))
            self.assertEqual(st, want)
            self.assertNotIn(KEY, head + body.decode())
        self.assertIn(b"obl key", body)
        everything = "".join(p.read_text(errors="replace") for p in self.d.rglob("*") if p.is_file()) + repr(self.bridge) + str(self.logged)
        self.assertNotIn(KEY, everything)

    def test_only_chat_completions(self):
        self.open("br-paths")
        for method, path in (("POST", "/v1/completions"), ("POST", "/v1/embeddings"), ("POST", "/v1/responses"), ("POST", "/v1/chat/completions/../x"), ("POST", "http://evil/v1/chat"),
                             ("GET", "/v1/chat/completions"), ("GET", "/v1/files"), ("DELETE", "/v1/models"), ("PUT", "/v1/chat/completions")):
            self.assertEqual(self.ask(chat(), method=method, path=path)[0], 403, (method, path))
        st, _, body = self.ask(b"", method="GET", path="/v1/models")
        self.assertEqual((st, [m["id"] for m in json.loads(body)["data"]]), (200, [LARGE, FLASH]))
        for head, want in (("POST /v1/chat/completions HTTP/1.1\r\n\r\n", 411), ("POST /v1/chat/completions HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", 411),
                           ("POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n", 411),
                           ("POST /v1/chat/completions HTTP/1.1\r\nContent-Length: -1\r\n\r\n", 411), ("POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n", 413)):
            self.assertEqual(self.ask(b"", raw_head=head)[0], want, head)
        self.assertEqual(self.ask(b'{"model": 1, "model": 2}')[0], 400)
        self.assertEqual(self.up.requests, [])

    def test_unreachable_upstream_costs_nothing(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.open("br-down", upstream=f"http://127.0.0.1:{port}/v1")
        self.assertEqual(self.ask(chat())[0], 502)
        self.assertEqual([(x["usage"], x["cost"]) for x in self.settled()], [("not-sent", 0.0)])

    def answer_raw(self, *parts, reset=False):
        """Point the bridge at a provider that sends exactly these bytes."""
        import struct
        srv = socket.create_server(("127.0.0.1", 0))

        def run():
            c, _ = srv.accept()
            with srv, c:
                got = b""
                while b"\r\n\r\n" not in got or not got.endswith(b"}"):
                    got += c.recv(65536)
                try:
                    for p in parts:
                        c.sendall(p)
                        time.sleep(0.1)
                except OSError:
                    pass
                if reset:
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        threading.Thread(target=run, daemon=True).start()
        self.bridge.port = srv.getsockname()[1]

    def test_cut_and_odd_provider_answers(self):
        head = "HTTP/1.1 {} X\r\nContent-Type: application/json\r\n{}\r\n"
        self.open("br-odd", limits={"session": 50, "day": 50})
        # an error body cut inside the key, by our own size limit
        self.answer_raw(head.format(500, "Content-Length: 2097152\r\n").encode(), b"e" * (1024 * 1024 - 20) + KEY.encode() + b"e" * 1024 * 1024)
        st, _, body = self.ask(chat())
        self.assertEqual((st, body.strip(b"e")), (500, b""))
        # a good reply cut inside the key, and an error body broken off
        stream = head.format(200, "Content-Length: 5000\r\n").encode() + b'{"x": "'
        self.answer_raw(stream, KEY[:15].encode())
        self.assertTrue(self.ask(chat())[2].endswith(b'{"x": "'))
        for reset in (False, True):
            self.answer_raw(head.format(500, "Content-Length: 5000\r\n").encode() + b'{"err', reset=reset)
            st, _, body = self.ask(chat())
            self.assertEqual((st, json.loads(body)["error"]["code"]), (502, "upstream_failed"))
        # running usage, then the end of the connection without a last chunk or [DONE]
        running = b'data: {"choices":[{}],"usage":{"prompt_tokens":9,"completion_tokens":1}}\n\n'
        for extra, reset in (("", False), ("", True), ("Content-Length: 5000\r\n", False)):
            self.answer_raw(head.format(200, extra).encode(), running, running, reset=reset)
            self.ask(chat(stream=True))
            s, r = self.settled()[-1], [x for x in lines(self.d) if x["t"] == "reserve"][-1]
            self.assertEqual((s["usage"], s["cost"]), ("estimated", r["worst"]))
        # complete replies whose end is only shown by the connection closing
        for s, data in ((True, b'data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":1}}\n\ndata: [DONE]\n\n'),
                        (False, b'{"choices":[{}],"usage":{"prompt_tokens":9,"completion_tokens":1}}')):
            self.answer_raw(head.format(200, "").encode(), data)
            self.assertEqual(self.ask(chat(stream=s))[0], 200)
            self.assertEqual(self.settled()[-1]["usage"], "reported")

    def test_ends_that_only_look_complete(self):
        self.open("br-ends", limits={"session": 50, "day": 50})
        head = "HTTP/1.1 {} X\r\nContent-Type: application/json\r\n{}\r\n"
        # an error body without a length, closed inside the key: no part of the key gets out
        for n in range(1, len(KEY)):
            self.answer_raw((head.format(500, "") + "err ").encode() + KEY[:n].encode())
            self.assertEqual(self.ask(chat())[2], b"err ", n)
        # running usage, then a stream that ends in good order without [DONE] or closing usage
        running = b'data: {"choices":[{}],"usage":{"prompt_tokens":9,"completion_tokens":1}}\n\n'
        self.answer_raw(head.format(200, f"Content-Length: {len(running)}\r\n").encode(), running)
        self.ask(chat(stream=True))
        s, r = self.settled()[-1], [x for x in lines(self.d) if x["t"] == "reserve"][-1]
        self.assertEqual((s["usage"], s["cost"], "cal" in s), ("estimated", r["worst"], False))

    def test_prompts_ending_in_an_assistant_message_are_not_remembered(self):
        lg = make(scratch("tail"), {"session": 50, "day": 50})
        for role, want in (("user", True), ("assistant", False)):
            a = lg.check(raw({**chat("x" * 400), "messages": [{"role": "user", "content": "q"}, {"role": role, "content": "y" * 400}]}))
            rec = a.finish(200, tap_json(usage(120, 5)))
            self.assertEqual("cal" in rec, want, role)

    def test_too_many_connections_get_an_answer(self):
        self.open("br-many", delay=0.3, max_connections=4, max_in_flight=2)
        t = time.time()
        socks = [self.send(chat(str(i), max_tokens=256)) for i in range(20)]
        codes = [self.read(s)[0] for s in socks]
        self.assertEqual((set(codes), len(codes)), ({200, 429}, 20))
        self.assertGreaterEqual(codes.count(200), 4)
        self.assertLess(time.time() - t, 5)  # the accept loop does not stall
        self.assertEqual(self.ask(chat())[0], 200)  # and nothing leaks

    def test_status_is_kept_up_to_date_by_the_bridge(self):
        self.open("br-status", limits={"session": 0.01, "day": 1})
        spend(self.lg, 0.02)
        self.lg.write_status()
        with open(self.d / "override", "a") as f:
            f.write("session s1\n")
        level = lambda: json.loads(self.lg.status_path.read_text())["sessions"]["s1"]["level"]  # noqa: E731
        self.assertEqual(level(), "blocked")
        for _ in range(40):
            if level() == "warn":
                break
            time.sleep(0.1)
        self.assertEqual(level(), "warn")

    def test_https_is_verified(self):
        d = scratch("br-tls-cert")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], cwd=d, check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / "c.pem", d / "k.pem")
        for name, host, ca, want in (("trusted", "localhost", str(d / "c.pem"), 200), ("unknown-ca", "localhost", None, 502), ("wrong-host", "127.0.0.1", str(d / "c.pem"), 502)):
            self.open("br-tls", upstream="https://placeholder/v1", ca_file=ca)
            self.up.close()
            self.up = WorstProvider(PRICES, tls=ctx)
            self.bridge.host, self.bridge.port = host, self.up.port
            st, _, body = self.ask(chat("hello"))
            self.assertEqual(st, want, (name, body))
            self.assertEqual(len(self.up.requests), want == 200)
            if want != 200:
                self.assertIn(b"certificate", body)
            self.tearDown()
        self.setUp()
        for bad in ("http://example.com/v1", "ftp://x", "https://user:pw@host/v1", "https://host/v1?x=1", "nonsense"):
            with self.assertRaises(ValueError):
                Bridge(self.lg, bad, KEY)
        for bad in ("", "a b", "a\r\nX: y", None):
            with self.assertRaises(ValueError):
                Bridge(self.lg, "https://host", bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
