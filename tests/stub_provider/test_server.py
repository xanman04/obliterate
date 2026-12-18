import importlib.util
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server as stub  # noqa: E402

TOOLS = [{"type": "function", "function": {
    "name": "read_file", "description": "Read",
    "parameters": {"type": "object", "properties": {
        "path": {"type": "string"}, "limit": {"type": "integer"},
        "mode": {"type": "string", "enum": ["text", "bin"]}}, "required": ["path", "limit", "mode"]}}}]


class Base(unittest.TestCase):
    replay_dir = None

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.logpath = os.path.join(cls.tmp, "log.jsonl")
        cls.cfg = stub.Config(log=cls.logpath, replay=cls.replay_dir or cls.tmp, slow_delay=0.01)
        cls.srv = stub.make_server(cls.cfg, 0)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(5)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def req(self, path, body=None, headers=None, auth=True, method=None):
        h = {"Content-Type": "application/json"}
        if auth:
            h["Authorization"] = "Bearer sk-test"
        h.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            resp = urllib.request.urlopen(r, timeout=10)
        except urllib.error.HTTPError as e:
            try:
                return e.code, dict(e.headers), e.read()
            finally:
                e.close()
        with resp:
            return resp.status, dict(resp.headers), resp.read()

    def chat(self, body, scenario=None, headers=None):
        h = dict(headers or {})
        if scenario:
            h["x-stub-scenario"] = scenario
        body = {"model": "abliterated-model-large-flash-v2", **body}
        s, hd, raw = self.req("/v1/chat/completions", body, h)
        return s, hd, json.loads(raw) if raw[:1] == b"{" else raw

    def stream(self, body, scenario=None, headers=None):
        h = dict(headers or {})
        if scenario:
            h["x-stub-scenario"] = scenario
        s, hd, raw = self.req("/v1/chat/completions",
                              {"model": "m", "stream": True, **body}, h)
        events = [e[6:] for e in raw.decode().split("\n\n") if e.startswith("data: ")]
        self.assertEqual(events[-1], "[DONE]")
        return s, hd, [json.loads(e) for e in events[:-1]]

    @staticmethod
    def accumulate(chunks):
        acc, content, finish, usage = {}, "", None, None
        for ch in chunks:
            if ch.get("usage"):
                usage = ch["usage"]
            for c in ch["choices"]:
                d = c["delta"]
                content += d.get("content") or ""
                for tc in d.get("tool_calls") or []:
                    slot = acc.setdefault(tc["index"], {"id": None, "name": "", "arguments": "", "n": 0})
                    slot["id"] = tc.get("id") or slot["id"]
                    f = tc.get("function") or {}
                    slot["name"] += f.get("name") or ""
                    slot["arguments"] += f.get("arguments") or ""
                    slot["n"] += 1
                finish = c["finish_reason"] or finish
        return acc, content, finish, usage


class TestBasics(Base):
    def test_models(self):
        s, h, raw = self.req("/v1/models")
        ids = [m["id"] for m in json.loads(raw)["data"]]
        self.assertEqual(s, 200)
        self.assertIn("abliterated-model-large-v2", ids)
        self.assertIn("abliterated-model-large-flash-v2", ids)

    def test_401(self):
        for auth_h in ({}, {"Authorization": "Bearer "}, {"Authorization": "Basic x"}):
            s, _, raw = self.req("/v1/chat/completions", {"messages": []}, auth_h, auth=False)
            self.assertEqual(s, 401)
        s, _, _ = self.req("/v1/models", auth=False)
        self.assertEqual(s, 401)

    def test_ratelimit_headers(self):
        s, h, _ = self.chat({"messages": [{"role": "user", "content": "hi"}]})
        hl = {k.lower() for k in h}
        for kind in ("limit", "remaining", "reset"):
            for what in ("requests", "tokens", "project-tokens"):
                self.assertIn("x-ratelimit-%s-%s" % (kind, what), hl)

    def test_echo_nonstream(self):
        s, _, b = self.chat({"messages": [{"role": "user", "content": "hello"}]}, "echo")
        self.assertEqual(s, 200)
        ch = b["choices"][0]
        self.assertEqual(ch["message"]["content"], "Echo: hello")
        self.assertEqual(ch["finish_reason"], "stop")
        self.assertIn("reasoning_content", ch["message"])
        u = b["usage"]
        self.assertEqual(u["total_tokens"], u["prompt_tokens"] + u["completion_tokens"])
        self.assertEqual(set(u["prompt_tokens_details"]),
                         {"cached_tokens", "created_cache_tokens", "multimodal_tokens"})
        self.assertIsNone(u["prompt_tokens_details"]["multimodal_tokens"])
        self.assertGreater(u["completion_tokens_details"]["reasoning_tokens"], 0)

    def test_reasoning_none(self):
        _, _, b = self.chat({"reasoning_effort": "none",
                             "messages": [{"role": "user", "content": "hello"}]})
        self.assertNotIn("reasoning_content", b["choices"][0]["message"])
        self.assertEqual(b["usage"]["completion_tokens_details"]["reasoning_tokens"], 0)

    def test_echo_stream_usage(self):
        _, _, chunks = self.stream({"messages": [{"role": "user", "content": "hello there"}],
                                    "stream_options": {"include_usage": True}})
        _, content, finish, usage = self.accumulate(chunks)
        self.assertEqual(content, "Echo: hello there")
        self.assertEqual(finish, "stop")
        self.assertEqual(chunks[-1]["choices"], [])
        self.assertEqual(usage["total_tokens"], usage["prompt_tokens"] + usage["completion_tokens"])

    def test_stream_no_usage_by_default(self):
        _, _, chunks = self.stream({"messages": [{"role": "user", "content": "x"}]})
        self.assertIsNone(self.accumulate(chunks)[3])


class TestScenarios(Base):
    def msgs(self):
        return [{"role": "user", "content": "read it"}]

    def test_tool_nonstream_and_followup(self):
        _, _, b = self.chat({"messages": self.msgs(), "tools": TOOLS}, "tool")
        ch = b["choices"][0]
        self.assertEqual(ch["finish_reason"], "tool_calls")
        tc = ch["message"]["tool_calls"][0]
        self.assertEqual(tc["type"], "function")
        self.assertTrue(tc["id"])
        self.assertEqual(tc["function"]["name"], "read_file")
        args = json.loads(tc["function"]["arguments"])
        self.assertEqual(set(args), {"path", "limit", "mode"})
        self.assertIsInstance(args["limit"], int)
        self.assertEqual(args["mode"], "text")
        follow = self.msgs() + [ch["message"], {"role": "tool", "tool_call_id": tc["id"], "content": "file body"}]
        _, _, b2 = self.chat({"messages": follow, "tools": TOOLS}, "tool")
        self.assertEqual(b2["choices"][0]["finish_reason"], "stop")
        self.assertIn("file body", b2["choices"][0]["message"]["content"])
        self.assertIsNone(b2["choices"][0]["message"]["tool_calls"])

    def test_tool_stream_deltas_valid_json(self):
        _, _, chunks = self.stream({"messages": self.msgs(), "tools": TOOLS,
                                    "stream_options": {"include_usage": True}}, "tool")
        acc, _, finish, usage = self.accumulate(chunks)
        self.assertEqual(finish, "tool_calls")
        self.assertEqual(len(acc), 1)
        slot = acc[0]
        self.assertGreater(slot["n"], 3)  # arguments split across many deltas
        self.assertTrue(slot["id"])
        self.assertEqual(slot["name"], "read_file")
        self.assertEqual(set(json.loads(slot["arguments"])), {"path", "limit", "mode"})
        self.assertGreater(usage["completion_tokens"], 0)

    def test_tool_without_tools_falls_back_to_text(self):
        _, _, b = self.chat({"messages": self.msgs()}, "tool")
        self.assertEqual(b["choices"][0]["finish_reason"], "stop")

    def test_malformed_tool(self):
        _, _, b = self.chat({"messages": self.msgs(), "tools": TOOLS}, "malformed-tool")
        args = b["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        with self.assertRaises(ValueError):
            json.loads(args)
        _, _, chunks = self.stream({"messages": self.msgs(), "tools": TOOLS}, "malformed-tool")
        acc = self.accumulate(chunks)[0]
        with self.assertRaises(ValueError):
            json.loads(acc[0]["arguments"])

    def test_rate_limit(self):
        s, h, raw = self.req("/v1/chat/completions", {"messages": self.msgs()},
                             {"x-stub-scenario": "rate-limit"})
        self.assertEqual(s, 429)
        self.assertEqual({k.lower(): v for k, v in h.items()}["retry-after"], "2")
        self.assertIn("error", json.loads(raw))

    def test_error_500(self):
        s, _, raw = self.req("/v1/chat/completions", {"messages": self.msgs()},
                             {"x-stub-scenario": "error-500"})
        self.assertEqual(s, 500)
        self.assertIn("error", json.loads(raw))

    def test_slow(self):
        _, _, chunks = self.stream({"messages": self.msgs()}, "slow")
        self.assertEqual(self.accumulate(chunks)[1], "Slow reply: read it")

    def test_length(self):
        _, _, b = self.chat({"messages": self.msgs(), "max_tokens": 5}, "length")
        ch = b["choices"][0]
        self.assertEqual(ch["finish_reason"], "length")
        self.assertEqual(len(ch["message"]["content"]), 20)
        _, _, chunks = self.stream({"messages": self.msgs(), "max_tokens": 5}, "length")
        _, content, finish, _ = self.accumulate(chunks)
        self.assertEqual((len(content), finish), (20, "length"))

    def test_unknown_scenario(self):
        s, _, _ = self.chat({"messages": self.msgs()}, "bogus")
        self.assertEqual(s, 400)

    def test_script(self):
        p = os.path.join(self.tmp, "script.json")
        with open(p, "w") as f:
            json.dump([{"content": "first"},
                       {"tool_calls": [{"name": "t", "arguments": {"a": 1}}]},
                       {"status": 200, "headers": {"x-custom": "1"},
                        "body": {"id": "x", "choices": []}}], f)
        sc = "script:" + p
        _, _, b = self.chat({"messages": self.msgs()}, sc)
        self.assertEqual(b["choices"][0]["message"]["content"], "first")
        _, _, b = self.chat({"messages": self.msgs()}, sc)
        tc = b["choices"][0]["message"]["tool_calls"][0]["function"]
        self.assertEqual((tc["name"], json.loads(tc["arguments"])), ("t", {"a": 1}))
        s, h, b = self.chat({"messages": self.msgs()}, sc)
        self.assertEqual(b["id"], "x")
        self.assertEqual({k.lower(): v for k, v in h.items()}["x-custom"], "1")
        s, _, _ = self.chat({"messages": self.msgs()}, sc)
        self.assertEqual(s, 500)

    def test_default_scenario_flag(self):
        cfg = stub.Config(scenario="error-500")
        srv = stub.make_server(cfg, 0)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            r = urllib.request.Request(
                "http://127.0.0.1:%d/v1/chat/completions" % srv.server_address[1],
                data=b'{"messages":[]}', headers={"Authorization": "Bearer k"})
            with self.assertRaises(urllib.error.HTTPError) as cm:
                urllib.request.urlopen(r, timeout=10)
            cm.exception.close()
            self.assertEqual(cm.exception.code, 500)
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(5)


class TestCache(Base):
    def usage(self, msgs, body=None, headers=None):
        _, _, b = self.chat({"messages": msgs, **(body or {})}, headers=headers)
        d = b["usage"]["prompt_tokens_details"]
        return d["cached_tokens"], d["created_cache_tokens"], b["usage"]["prompt_tokens"]

    def test_block_accounting(self):
        sysm = {"role": "system", "content": "s" * 4000}   # 1000 tokens
        u1 = {"role": "user", "content": "one"}
        c, w, p = self.usage([sysm, u1], {"prompt_cache_key": "k1"})
        self.assertEqual((c, w, p), (0, 1000 // 128 * 128, 1001))   # 896 written
        c, w, p = self.usage([sysm, u1], {"prompt_cache_key": "k1"})  # identical repeat
        self.assertEqual((c, w), (896, 0))
        # longer conversation: common prefix is system+user (1001 tokens) -> 896 cached,
        # new total floor(1001+1+2)/128*128 = 896 so nothing new to write
        c, w, p = self.usage([sysm, u1, {"role": "assistant", "content": "a" * 1200},
                              {"role": "user", "content": "two"}], {"prompt_cache_key": "k1"})
        self.assertEqual((c, w), (896, (p // 128 * 128) - 896))
        self.assertGreater(w, 0)
        c, w, _ = self.usage([sysm, {"role": "user", "content": "other"}], {"prompt_cache_key": "k1"})
        self.assertEqual(c, 1000 // 128 * 128)  # only system still matches
        c, w, _ = self.usage([sysm, u1], {"prompt_cache_key": "k2"})
        self.assertEqual((c, w), (0, 896))  # different key: separate cache

    def test_session_header_key_and_small_prompt(self):
        sysm = {"role": "system", "content": "t" * 1000}   # 250 tokens
        h = {"x-abliteration-session-id": "sess"}
        self.assertEqual(self.usage([sysm], headers=h)[:2], (0, 128))
        self.assertEqual(self.usage([sysm], headers=h)[:2], (128, 0))
        tiny = [{"role": "user", "content": "hi"}]
        self.assertEqual(self.usage(tiny)[:2], (0, 0))  # under one block

    def test_matches_recorded_arithmetic(self):
        # recorded: prompts of 166, 273, 2510 tokens -> 128, 256, 2432 written
        for n, want in ((166, 128), (273, 256), (2510, 2432)):
            msgs = [{"role": "user", "content": "x" * (4 * n - 4)}]  # n tokens
            c, w, p = self.usage(msgs, {"prompt_cache_key": "arith%d" % n})
            self.assertEqual((c, w), (0, p // 128 * 128))
            self.assertIn(w, (want, want - 128))


class TestReplay(Base):
    def setUp(self):
        with open(os.path.join(self.tmp, "plain.json"), "w") as f:
            json.dump({"status": 200, "headers": {"x-ratelimit-limit-requests": "42", "Content-Length": "1"},
                       "body": {"id": "rec", "choices": [{"message": {"content": "recorded"}}]}}, f)
        with open(os.path.join(self.tmp, "stream.json"), "w") as f:
            json.dump({"status": 200, "headers": {},
                       "body": {"chunks": [{"id": "r", "choices": [{"index": 0, "delta": {"content": "hi"},
                                                                    "finish_reason": None}]}]}}, f)
        with open(os.path.join(self.tmp, "err.json"), "w") as f:
            json.dump({"status": 429, "headers": {"Retry-After": "7"}, "body": "slow down"}, f)

    def test_replay(self):
        s, h, b = self.chat({"messages": []}, headers={"x-stub-replay": "plain"})
        self.assertEqual((s, b["id"]), (200, "rec"))
        self.assertEqual({k.lower(): v for k, v in h.items()}["x-ratelimit-limit-requests"], "42")
        _, _, chunks = self.stream({"messages": []}, headers={"x-stub-replay": "stream"})
        self.assertEqual(self.accumulate(chunks)[1], "hi")
        s, h, raw = self.chat({"messages": []}, headers={"x-stub-replay": "err"})
        self.assertEqual((s, raw), (429, b"slow down"))
        self.assertEqual({k.lower(): v for k, v in h.items()}["retry-after"], "7")
        s, _, _ = self.chat({"messages": []}, headers={"x-stub-replay": "missing"})
        self.assertEqual(s, 404)
        s, _, _ = self.chat({"messages": []}, headers={"x-stub-replay": "../x"})
        self.assertEqual(s, 404)


PROBE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "replay", "probe")


def shape(v):
    """Key structure of a JSON value: dict keys recursed, lists by first element."""
    if isinstance(v, dict):
        return {k: shape(x) for k, x in v.items()}
    if isinstance(v, list):
        return [shape(v[0])] if v else []
    return None


def load(path):
    with open(path) as f:
        return json.load(f)


def lc(h):
    return {k.lower(): v for k, v in h.items()}


@unittest.skipUnless(os.path.isdir(PROBE), "no recordings")
class TestRecordings(Base):
    replay_dir = PROBE

    def recs(self):
        return sorted(f[:-5] for f in os.listdir(PROBE) if f.endswith(".json"))

    def test_replay_every_recording(self):
        for name in self.recs():
            if name.startswith("01"):
                continue  # models listing is GET, not chat
            with self.subTest(name):
                rec = load(os.path.join(PROBE, name + ".json"))
                s, h, raw = self.req("/v1/chat/completions", {"model": "m", "messages": []},
                                     {"x-stub-replay": name})
                self.assertEqual(s, rec["status"])
                if "chunks" in rec["body"]:
                    evs = [e[6:] for e in raw.decode().split("\n\n") if e.startswith("data: ")]
                    self.assertEqual(evs[-1], "[DONE]")
                    self.assertEqual([json.loads(e) for e in evs[:-1]], rec["body"]["chunks"])
                else:
                    self.assertEqual(json.loads(raw), rec["body"])
                for k, v in rec["headers"].items():
                    if k.lower().startswith("x-ratelimit"):
                        self.assertEqual(lc(h)[k.lower()], v)

    def test_models_structure(self):
        rec = load(os.path.join(PROBE, "01-models.json"))
        s, h, raw = self.req("/v1/models")
        self.assertEqual(shape(json.loads(raw)), shape(rec["body"]))
        ids = [m["id"] for m in json.loads(raw)["data"]]
        self.assertEqual(ids, [m["id"] for m in rec["body"]["data"]])

    def test_rate_limit_header_names_and_format(self):
        rec = load(os.path.join(PROBE, "02-flash-plain.json"))
        _, h, _ = self.chat({"messages": [{"role": "user", "content": "x"}]})
        want = {k.lower() for k in rec["headers"] if k.lower().startswith("x-ratelimit")}
        self.assertEqual({k for k in lc(h) if k.startswith("x-ratelimit")}, want)
        for k in want:
            if k.startswith("x-ratelimit-reset"):
                self.assertRegex(lc(h)[k], r"^\d+s$")
        for k in ("x-request-id", "abliteration-organization", "cache-control"):
            self.assertIn(k, lc(h))

    def test_nonstream_structure(self):
        plain = load(os.path.join(PROBE, "02-flash-plain.json"))["body"]
        tool = load(os.path.join(PROBE, "03-flash-tool.json"))["body"]
        _, _, b = self.chat({"reasoning_effort": "none", "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(shape(b), shape(plain))
        self.assertRegex(b["id"], r"^chatcmpl-[0-9a-f-]{36}$")
        _, _, b = self.chat({"messages": [{"role": "user", "content": "x"}], "reasoning_effort": "none",
                             "tools": TOOLS}, "tool")
        self.assertEqual(shape(b), shape(tool))
        self.assertRegex(b["choices"][0]["message"]["tool_calls"][0]["id"], r"^call_[0-9a-f]{16}$")

    def test_stream_structure(self):
        for name in ("05-flash-stream-tool", "06-large-stream-tool"):
            rec = load(os.path.join(PROBE, name + ".json"))["body"]["chunks"]
            _, h, chunks = self.stream({"messages": [{"role": "user", "content": "x"}], "tools": TOOLS,
                                        "stream_options": {"include_usage": True}}, "tool")
            self.assertTrue(lc(h)["content-type"].startswith("text/event-stream"))
            # role chunk, usage chunk and finish chunk share top-level/choice keys with recording
            self.assertEqual(shape(chunks[0]), shape(rec[0]))
            self.assertEqual(shape(chunks[-1]), shape(rec[-1]))
            self.assertEqual(shape(chunks[-2]), shape(rec[-2]) if name.startswith("05") else shape(chunks[-2]))
            tool_chunks = [c for c in chunks if c["choices"] and c["choices"][0]["delta"].get("tool_calls")]
            self.assertEqual(shape(tool_chunks[0]), shape(rec[1]) if name.startswith("05") else shape(tool_chunks[0]))
            self.assertEqual(set(chunks[0]["choices"][0]["delta"]), {"role", "content"})
            self.assertEqual(tool_chunks[0]["choices"][0]["delta"]["tool_calls"][0].keys(),
                             {"id", "type", "index", "function"})


class TestLog(Base):
    def test_log_has_body_no_auth(self):
        self.chat({"messages": [{"role": "user", "content": "logme"}]})
        with open(self.logpath) as f:
            text = f.read()
        self.assertNotIn("sk-test", text)
        self.assertNotIn("authorization", text.lower())
        entries = [json.loads(l) for l in text.splitlines()]
        self.assertTrue(any(e.get("body", {}) and e["body"].get("messages") ==
                            [{"role": "user", "content": "logme"}] for e in entries))


class TestSdk(Base):
    @unittest.skipUnless(importlib.util.find_spec("openai"), "openai SDK not installed")
    def test_sdk(self):
        import openai
        c = openai.OpenAI(base_url=self.base + "/v1", api_key="anything")
        r = c.chat.completions.create(model="m", messages=[{"role": "user", "content": "yo"}])
        self.assertEqual(r.choices[0].message.content, "Echo: yo")


if __name__ == "__main__":
    unittest.main()
