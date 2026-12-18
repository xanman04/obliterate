#!/usr/bin/env python3
"""Local stub of an OpenAI-compatible Chat Completions provider.

Standard library only. Binds to 127.0.0.1. Never forwards requests anywhere.
First stdout line is the base URL, e.g. http://127.0.0.1:41234/v1
"""
import argparse
import json
import math
import os
import re
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODELS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models.json")
BLOCK = 128  # prompt-cache accounting granularity, in tokens (observed on the real API)
SCENARIOS = {"echo", "tool", "malformed-tool", "rate-limit", "error-500", "slow", "length"}
SKIP_REPLAY_HEADERS = {"content-length", "transfer-encoding", "connection", "date", "server",
                       "content-encoding", "keep-alive"}
LOREM = ("The quick brown fox jumps over the lazy dog while the stub provider keeps "
         "producing deterministic filler text so that length limits can be exercised. ") * 40


def est_tokens(text):
    return int(math.ceil(len(text) / 4.0)) if text else 0


def message_text(m):
    c = m.get("content")
    if isinstance(c, list):
        c = "".join(p.get("text", "") for p in c if isinstance(p, dict))
    parts = [str(c or "")]
    if m.get("tool_calls"):
        parts.append(json.dumps(m["tool_calls"], sort_keys=True))
    return "".join(parts)


def msg_key(m):
    return json.dumps(m, sort_keys=True)


def sample_from_schema(schema, name=""):
    """Plausible value for a JSON schema."""
    if not isinstance(schema, dict):
        return "example"
    if "const" in schema:
        return schema["const"]
    if "default" in schema:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]
    for k in ("anyOf", "oneOf"):
        if schema.get(k):
            return sample_from_schema(schema[k][0], name)
    t = schema.get("type")
    if isinstance(t, list):
        t = next((x for x in t if x != "null"), "string")
    if t is None and "properties" in schema:
        t = "object"
    if t == "object":
        props = schema.get("properties") or {}
        req = schema.get("required") or list(props)
        return {k: sample_from_schema(props.get(k, {}), k) for k in req}
    if t == "array":
        return [sample_from_schema(schema.get("items", {}), name)]
    if t == "integer":
        return max(1, int(schema.get("minimum", 1)))
    if t == "number":
        return float(max(1.5, schema.get("minimum", 1.5)))
    if t == "boolean":
        return True
    n = name.lower()
    if "path" in n or "file" in n:
        return "example.txt"
    if "command" in n or n == "cmd":
        return "echo hello"
    if "url" in n:
        return "https://example.com"
    if "query" in n or "pattern" in n:
        return "example"
    return "example"


class Config:
    def __init__(self, scenario="echo", models=None, log=None, replay=None,
                 slow_delay=0.2, rate_limit=60):
        self.scenario = scenario
        with open(MODELS_FILE) as f:
            listing = json.load(f)
        self.model_objs = listing["data"]
        self.models = [m["id"] for m in self.model_objs]
        template = next(m for m in self.model_objs if m["id"] == "abliterated-model-large-flash-v2")
        for extra in models or []:
            if extra not in self.models:
                self.models.append(extra)
                self.model_objs.append({**template, "id": extra, "name": extra, "display_name": extra})
        self.log = log
        self.replay = replay
        self.slow_delay = slow_delay
        self.rate_limit = rate_limit
        self.lock = threading.Lock()
        self.cache = {}        # key -> list of message-key lists
        self.script_pos = {}   # file -> next index
        self.requests = 0
        self.tokens = 0

    def append_log(self, entry):
        if not self.log:
            return
        with self.lock:
            with open(self.log, "a") as f:
                f.write(json.dumps(entry) + "\n")


def make_plan(cfg, scenario, body):
    """Return dict(content, reasoning, tool_calls[{name,arguments}], finish_reason)."""
    msgs = body.get("messages") or []
    tools = body.get("tools") or []
    choice = body.get("tool_choice")
    last = msgs[-1] if msgs else {}
    last_user = next((message_text(m) for m in reversed(msgs) if m.get("role") == "user"), "")
    reasoning = None if body.get("reasoning_effort") == "none" else "Considering the request."

    if scenario in ("tool", "malformed-tool") and tools and choice != "none":
        if last.get("role") == "tool":
            return dict(content="Tool result received: " + message_text(last)[:200],
                        reasoning=reasoning, tool_calls=[], finish_reason="stop")
        fn = tools[0].get("function", {})
        if isinstance(choice, dict):
            want = (choice.get("function") or {}).get("name")
            for t in tools:
                if t.get("function", {}).get("name") == want:
                    fn = t["function"]
        args = sample_from_schema(fn.get("parameters") or {"type": "object"})
        if scenario == "malformed-tool":
            s = json.dumps(args)
            arguments = s[:-1] + ", "  # truncated, invalid JSON
        else:
            arguments = json.dumps(args)
        return dict(content=None, reasoning=reasoning,
                    tool_calls=[dict(name=fn.get("name", "tool"), arguments=arguments)],
                    finish_reason="tool_calls")
    if scenario == "length":
        limit = body.get("max_completion_tokens") or body.get("max_tokens") or 16
        text = LOREM[: int(limit) * 4]
        return dict(content=text, reasoning=None, tool_calls=[], finish_reason="length")
    if scenario == "slow":
        return dict(content="Slow reply: " + last_user, reasoning=reasoning,
                    tool_calls=[], finish_reason="stop")
    return dict(content="Echo: " + last_user, reasoning=reasoning, tool_calls=[],
                finish_reason="stop")


def plan_from_script(entry):
    tcs = []
    for t in entry.get("tool_calls") or []:
        a = t.get("arguments", {})
        tcs.append(dict(name=t["name"], arguments=a if isinstance(a, str) else json.dumps(a)))
    fr = entry.get("finish_reason") or ("tool_calls" if tcs else "stop")
    return dict(content=entry.get("content"), reasoning=entry.get("reasoning_content"),
                tool_calls=tcs, finish_reason=fr)


def compute_usage(cfg, body, plan, key):
    msgs = body.get("messages") or []
    # Prefix order as sent to the model: tools first, then messages.
    items = []
    if body.get("tools"):
        items.append((json.dumps(body["tools"], sort_keys=True),
                      est_tokens(json.dumps(body["tools"], sort_keys=True))))
    items += [(msg_key(m), est_tokens(message_text(m))) for m in msgs]
    prompt_tokens = sum(t for _, t in items)
    keys = [k for k, _ in items]
    writable = prompt_tokens // BLOCK * BLOCK
    key = key or "__default__"  # real API caches prefixes automatically, hint or not
    with cfg.lock:
        best = 0
        for prev in cfg.cache.get(key, []):
            n = 0
            while n < len(prev) and n < len(keys) and prev[n] == keys[n]:
                n += 1
            best = max(best, n)
        common = sum(t for _, t in items[:best])
        cached = min(common // BLOCK * BLOCK, writable)
        cfg.cache.setdefault(key, []).append(keys)
    created = writable - cached
    reasoning_tokens = est_tokens(plan.get("reasoning") or "")
    completion = (est_tokens(plan.get("content") or "") + reasoning_tokens
                  + sum(est_tokens(t["arguments"]) + est_tokens(t["name"]) for t in plan["tool_calls"]))
    return {"prompt_tokens": prompt_tokens, "completion_tokens": completion,
            "total_tokens": prompt_tokens + completion,
            "prompt_tokens_details": {"cached_tokens": cached, "created_cache_tokens": created,
                                      "multimodal_tokens": None},
            "completion_tokens_details": {"reasoning_tokens": reasoning_tokens}}


def new_call_id():
    return "call_" + uuid.uuid4().hex[:16]


def split_pieces(s, n):
    return [s[i:i + n] for i in range(0, len(s), n)] or [""]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    cfg = None  # set on subclass

    def log_message(self, fmt, *args):  # never log headers/auth
        pass

    # ---- helpers
    def count_request(self):
        with self.cfg.lock:
            self.cfg.requests += 1

    def rl_headers(self, tokens=0):
        c = self.cfg
        with c.lock:
            c.tokens += tokens
            used_r, used_t = c.requests, c.tokens
        rem_r = max(0, c.rate_limit - used_r)
        out = {"abliteration-organization": "org_stub", "x-request-id": str(uuid.uuid4())}
        for name, limit, used in (("requests", c.rate_limit, used_r), ("tokens", 1000000, used_t),
                                  ("project-tokens", 1500000, used_t)):
            rem = max(0, limit - used) if name != "requests" else rem_r
            out["x-ratelimit-limit-" + name] = str(limit)
            out["x-ratelimit-remaining-" + name] = str(rem)
            out["x-ratelimit-reset-" + name] = "9s"
        out["Cache-Control"] = "no-store"
        return out

    def send_json(self, status, obj, extra=None):
        data = json.dumps(obj).encode() if not isinstance(obj, (bytes, str)) else (
            obj if isinstance(obj, bytes) else obj.encode())
        self.send_response(status)
        ctype = "application/json" if not isinstance(obj, (bytes, str)) else "text/plain"
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in {**self.rl, **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def error(self, status, msg, etype, extra=None):
        self.send_json(status, {"error": {"message": msg, "type": etype, "param": None,
                                          "code": etype}}, extra)

    def authed(self):
        a = self.headers.get("Authorization", "")
        return a.lower().startswith("bearer ") and a[7:].strip() != ""

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return None

    # ---- routes
    def do_GET(self):
        self.count_request()
        self.rl = self.rl_headers()
        path = self.path.split("?")[0]
        self.cfg.append_log({"ts": time.time(), "method": "GET", "path": path})
        if not self.authed():
            return self.error(401, "Missing or empty bearer token.", "invalid_api_key")
        if path == "/v1/models":
            return self.send_json(200, {"object": "list", "data": self.cfg.model_objs})
        self.error(404, "Not found", "not_found")

    def do_POST(self):
        self.count_request()
        self.rl = self.rl_headers()
        path = self.path.split("?")[0]
        body = self.read_body()
        scenario = self.headers.get("x-stub-scenario") or self.cfg.scenario
        hdrs = {k.lower(): v for k, v in self.headers.items()
                if k.lower() not in ("authorization", "proxy-authorization", "cookie")}
        self.cfg.append_log({"ts": time.time(), "method": "POST", "path": path,
                             "scenario": scenario, "headers": hdrs, "body": body})
        if not self.authed():
            return self.error(401, "Missing or empty bearer token.", "invalid_api_key")
        if path != "/v1/chat/completions":
            return self.error(404, "Not found", "not_found")
        if not isinstance(body, dict):
            return self.error(400, "Invalid JSON body.", "invalid_request_error")
        self.handle_chat(body, scenario)

    def handle_chat(self, body, scenario):
        cfg = self.cfg
        replay_name = self.headers.get("x-stub-replay")
        if replay_name:
            return self.handle_replay(replay_name)
        if scenario == "rate-limit":
            return self.error(429, "Rate limit exceeded.", "rate_limit_exceeded",
                              {"Retry-After": "2", "x-ratelimit-remaining-requests": "0",
                               "x-ratelimit-remaining-tokens": "0"})
        if scenario == "error-500":
            return self.error(500, "Internal server error (stub).", "server_error")
        if scenario.startswith("script:"):
            fpath = scenario[len("script:"):]
            try:
                with open(fpath) as f:
                    entries = json.load(f)
            except (OSError, ValueError) as e:
                return self.error(500, "Cannot load script: %s" % e, "server_error")
            with cfg.lock:
                i = cfg.script_pos.get(fpath, 0)
                cfg.script_pos[fpath] = i + 1
            if i >= len(entries):
                return self.error(500, "Script exhausted after %d responses." % len(entries),
                                  "server_error")
            entry = entries[i]
            if "status" in entry and "body" in entry:
                return self.serve_recorded(entry, bool(body.get("stream")))
            plan = plan_from_script(entry)
        elif scenario in SCENARIOS:
            plan = make_plan(cfg, scenario, body)
        else:
            return self.error(400, "Unknown scenario %r" % scenario, "invalid_request_error")

        key = body.get("prompt_cache_key") or self.headers.get("x-abliteration-session-id")
        usage = compute_usage(cfg, body, plan, key)
        model = body.get("model") or cfg.models[0]
        delay = 0.0
        if scenario == "slow":
            try:
                delay = float(self.headers.get("x-stub-delay") or cfg.slow_delay)
            except ValueError:
                delay = cfg.slow_delay
        cid = "chatcmpl-" + str(uuid.uuid4())
        self.rl = self.rl_headers(usage["total_tokens"])
        if body.get("stream"):
            self.stream_plan(body, plan, usage, model, cid, delay)
        else:
            if delay:
                time.sleep(delay * 3)
            content = plan["content"]
            if content is None and not plan["tool_calls"]:
                content = ""
            msg = {"role": "assistant", "content": content, "refusal": None, "name": None,
                   "tool_call_id": None, "tool_calls": None, "function_call": None,
                   "annotations": None}
            if plan["reasoning"]:
                msg["reasoning_content"] = plan["reasoning"]
            if plan["tool_calls"]:
                msg["tool_calls"] = [
                    {"id": new_call_id(), "type": "function",
                     "function": {"name": t["name"], "arguments": t["arguments"]}}
                    for t in plan["tool_calls"]]
            self.send_json(200, {
                "id": cid, "object": "chat.completion", "created": int(time.time()),
                "model": model,
                "choices": [{"index": 0, "message": msg, "logprobs": None,
                             "finish_reason": plan["finish_reason"]}],
                "usage": usage, "service_tier": None, "prompt_logprobs": None})

    def stream_plan(self, body, plan, usage, model, cid, delay):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        for k, v in self.rl.items():
            self.send_header(k, v)
        self.end_headers()
        self.close_connection = True
        created = int(time.time())
        first = [True]

        def emit(delta, finish=None, usage_chunk=None, last=False):
            ch = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model}
            if usage_chunk:
                ch["choices"] = []
                u = json.loads(json.dumps(usage_chunk))
                u["prompt_tokens_details"].pop("multimodal_tokens", None)  # as the real stream does
                ch["usage"] = {"prompt_tokens": u["prompt_tokens"], "total_tokens": u["total_tokens"],
                               "completion_tokens": u["completion_tokens"],
                               "prompt_tokens_details": u["prompt_tokens_details"],
                               "completion_tokens_details": u["completion_tokens_details"]}
            else:
                choice = {"index": 0, "delta": delta, "logprobs": None, "finish_reason": finish}
                if last:
                    choice.update({"stop_reason": None, "token_ids": None, "weight_versions": None})
                elif not first[0]:
                    choice["token_ids"] = None
                ch["choices"] = [choice]
                if first[0]:
                    ch["prompt_token_ids"] = None
                    ch["prompt_text"] = None
                else:
                    ch["kv_transfer_params"] = None
                first[0] = False
            self.wfile.write(("data: %s\n\n" % json.dumps(ch)).encode())
            self.wfile.flush()
            if delay:
                time.sleep(delay)

        try:
            emit({"role": "assistant", "content": ""})
            if plan["reasoning"]:
                for p in split_pieces(plan["reasoning"], 12):
                    emit({"reasoning_content": p})
            if plan["content"]:
                for p in re.findall(r"\s*\S+|\s+", plan["content"]):
                    emit({"content": p})
            for i, t in enumerate(plan["tool_calls"]):
                emit({"tool_calls": [{"id": new_call_id(), "type": "function", "index": i,
                                      "function": {"name": t["name"]}}]})
                for p in split_pieces(t["arguments"], 4):
                    emit({"tool_calls": [{"index": i, "function": {"arguments": p}}]})
            emit({}, finish=plan["finish_reason"], last=True)
            if (body.get("stream_options") or {}).get("include_usage"):
                emit(None, usage_chunk=usage)
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ---- replay
    def handle_replay(self, name):
        d = self.cfg.replay
        if not d or not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
            return self.error(404, "Replay %r not available." % name, "not_found")
        p = os.path.join(d, name if name.endswith(".json") else name + ".json")
        try:
            with open(p) as f:
                entry = json.load(f)
        except (OSError, ValueError):
            return self.error(404, "Replay %r not found." % name, "not_found")
        self.serve_recorded(entry, None)

    def serve_recorded(self, entry, want_stream):
        status = int(entry.get("status", 200))
        extra = {k: v for k, v in (entry.get("headers") or {}).items()
                 if k.lower() not in SKIP_REPLAY_HEADERS and k.lower() != "content-type"}
        body = entry.get("body")
        if isinstance(body, dict) and "chunks" in body:
            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "close")
            for k, v in {**self.rl, **extra}.items():
                self.send_header(k, v)
            self.end_headers()
            self.close_connection = True
            try:
                for ch in body["chunks"]:
                    self.wfile.write(("data: %s\n\n" % json.dumps(ch)).encode())
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        merged = {**self.rl, **extra}
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            ctype = "application/json"
        else:
            data = str(body if body is not None else "").encode()
            ctype = "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in merged.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)


def make_server(cfg, port=0, host="127.0.0.1"):
    handler = type("BoundHandler", (Handler,), {"cfg": cfg})
    srv = ThreadingHTTPServer((host, port), handler)
    srv.daemon_threads = True
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description="Local stub OpenAI-compatible provider")
    ap.add_argument("--port", type=int, default=0, help="0 = pick a free port")
    ap.add_argument("--scenario", default="echo",
                    help="default scenario: %s, script:<file>" % ", ".join(sorted(SCENARIOS)))
    ap.add_argument("--model", action="append", default=[], help="extra model id (repeatable)")
    ap.add_argument("--log", help="JSONL request log path (auth headers never logged)")
    ap.add_argument("--replay", help="directory of recorded response JSON files")
    ap.add_argument("--slow-delay", type=float, default=0.2, help="seconds between slow chunks")
    a = ap.parse_args(argv)
    cfg = Config(a.scenario, a.model, a.log, a.replay, a.slow_delay)
    srv = make_server(cfg, a.port)
    print("http://127.0.0.1:%d/v1" % srv.server_address[1], flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
