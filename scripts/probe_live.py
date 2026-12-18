#!/usr/bin/env python3
"""Live compatibility probe for the abliteration API.

Sends a small fixed set of requests (expected total well under 2 cents) and
reports what the API actually does. Requires --live. Reads ABLIT_KEY from the
project's .env; the key is only ever placed in the Authorization header and is
never printed or saved. Responses are saved to tests/replay/probe/ for use as offline fixtures, after scrub()
has replaced ids, timestamps, fingerprints and rate-limit values (in headers, bodies and error bodies) with fixed
dummies.
"""
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request

BASE = "https://api.abliteration.ai/v1"
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "replay" / "probe"
PRICES = {  # USD per 1M tokens: input, cached input, output (docs, 2026-12-16)
    "abliterated-model-large-v2": (3.0, 0.30, 5.0),
    "abliterated-model-large-flash-v2": (1.0, 0.10, 2.0),
}
FLASH, LARGE = "abliterated-model-large-flash-v2", "abliterated-model-large-v2"
HARD_CAP_USD = 0.05  # abort if the running estimate passes this
spent = 0.0

WEATHER_TOOL = [{
    "type": "function",
    "function": {
        "name": "get_weather",
        "description": "Get the current weather for a city.",
        "parameters": {
            "type": "object",
            "properties": {"city": {"type": "string"}},
            "required": ["city"],
        },
    },
}]


def load_key():
    for line in (ROOT / ".env").read_text().splitlines():
        if line.startswith("ABLIT_KEY="):
            k = line.split("=", 1)[1].strip().strip('"').strip("'")
            if k:
                _SECRETS.append(k)
                return k
    sys.exit("ABLIT_KEY missing from .env")


def cost(model, usage):
    if model not in PRICES or not usage:
        return 0.0
    pi, pc, po = PRICES[model]
    prompt = usage.get("prompt_tokens", 0)
    cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0) or 0
    out = usage.get("completion_tokens", 0)
    return ((prompt - cached) * pi + cached * pc + out * po) / 1e6


# ---- scrubbing: nothing that identifies an account, a request or a moment may reach a saved fixture
DUMMY_TIME = 1700000000
DUMMY_LIMITS = {"requests": 60, "tokens": 1000000, "project-tokens": 1500000}  # fixed stand-ins, not the account's
_SECRETS = []  # key values seen by load_key(); removed from anything saved
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_TEXT_RULES = [
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer REDACTED"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "sk-REDACTED"),
    (re.compile(r"\bchatcmpl-[A-Za-z0-9-]+"), "chatcmpl-0000"),
    (re.compile(r"\bcall_[A-Za-z0-9]+"), "call_0000"),
    (re.compile(r"\b(req|resp|org|proj)_[A-Za-z0-9]+"), r"\1_0000"),
    (_UUID, "00000000-0000-0000-0000-000000000000"),
]


def scrub_headers(headers):
    """Keep content type, rate-limit and retry headers with fixed dummy values; drop everything else."""
    out = {}
    for k, v in headers.items():
        low = k.lower()
        if low.startswith("content-type"):
            out[k] = v
        elif low.startswith("x-ratelimit"):
            m = re.match(r"x-ratelimit-(limit|remaining|reset)-(.+)", low)
            lim = DUMMY_LIMITS.get(m.group(2)) if m else None
            if m and lim is not None:
                out[k] = {"limit": str(lim), "remaining": str(lim - 1), "reset": "1s"}[m.group(1)]
            else:
                out[k] = "1"
        elif low.startswith("retry-after"):
            out[k] = "1"
    return out


def scrub_text(text):
    for s in _SECRETS:
        text = text.replace(s, "REDACTED")
    for rx, repl in _TEXT_RULES:
        text = rx.sub(repl, text)
    return text


def scrub_body(body):
    """Replace response ids, tool-call ids, `created` times and fingerprints with fixed dummies, keeping the
    structure. Ids are numbered in order of first appearance, so chunks of one reply keep one id."""
    seen = {}

    def dummy(kind, value):
        n = seen.setdefault((kind, value), len(seen) + 1)
        return f"chatcmpl-00000000-0000-0000-0000-{n:012d}" if kind == "chat" else f"call_{n:016d}"

    def walk(o):
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                if k == "id" and isinstance(v, str) and v.startswith("chatcmpl-"):
                    out[k] = dummy("chat", v)
                elif k == "id" and isinstance(v, str) and v.startswith("call_"):
                    out[k] = dummy("call", v)
                elif k == "created" and isinstance(v, int):
                    out[k] = DUMMY_TIME
                elif k in ("system_fingerprint", "sampling_limits_revision") and isinstance(v, str):
                    out[k] = "fp_dummy" if k == "system_fingerprint" else "0" * 16
                else:
                    out[k] = walk(v)
            return out
        if isinstance(o, list):
            return [walk(x) for x in o]
        if isinstance(o, str):
            return scrub_text(o)
        return o

    if isinstance(body, str):  # an error body: JSON text or plain text
        try:
            return json.dumps(walk(json.loads(body)))
        except ValueError:
            return scrub_text(body)
    return walk(body)


def save(name, status, headers, body):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{name}.json").write_text(json.dumps(
        {"status": status, "headers": scrub_headers(headers), "body": scrub_body(body)}, indent=2))


def call(name, key, method, path, payload=None, extra_headers=None, stream=False):
    global spent
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Authorization", f"Bearer {key}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    t0 = time.time()
    try:
        resp = urllib.request.urlopen(req, timeout=120)
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:2000]
        save(name, e.code, dict(e.headers), body)
        print(f"[{name}] HTTP {e.code}: {scrub_text(body)}")
        sys.exit(f"stopping at first unexpected error ({name})")
    headers = dict(resp.headers)
    if stream:
        chunks, raw = [], []
        for line in resp:
            line = line.decode().strip()
            if not line.startswith("data:"):
                continue
            raw.append(line)
            d = line[5:].strip()
            if d == "[DONE]":
                break
            chunks.append(json.loads(d))
        body = {"chunks": chunks}
    else:
        body = json.loads(resp.read())
    save(name, resp.status, headers, body)
    dt = time.time() - t0
    return headers, body, dt


def ratelimit(headers):
    return {k: v for k, v in headers.items() if k.lower().startswith(("x-ratelimit", "retry-after"))}


def check_tool_call(tc):
    args = tc["function"]["arguments"]
    try:
        parsed = json.loads(args)
        return f"valid JSON {parsed}"
    except Exception as e:  # noqa: BLE001
        return f"INVALID JSON ({e}): {args[:200]!r}"


def report(name, model, body, dt, headers=None):
    global spent
    usage = body.get("usage") or {}
    c = cost(model, usage)
    spent += c
    print(f"\n[{name}] {model} {dt:.1f}s  est ${c:.5f}  (running ${spent:.5f})")
    print(f"  usage: {json.dumps(usage)}")
    if headers is not None:
        print(f"  rate-limit headers: {ratelimit(headers)}")
    if spent > HARD_CAP_USD:
        sys.exit(f"running estimate ${spent:.4f} passed hard cap ${HARD_CAP_USD}")


def main():
    if "--live" not in sys.argv:
        sys.exit("refusing to call the real API without --live")
    key = load_key()

    # 1. models (free)
    h, b, dt = call("01-models", key, "GET", "/models")
    ids = [m.get("id") for m in b.get("data", [])]
    print(f"[01-models] {len(ids)} models: {ids}")
    print(f"  rate-limit headers: {ratelimit(h)}")
    for m in (FLASH, LARGE):
        if m not in ids:
            print(f"  WARNING: {m} not in model list")

    # 2. plain message, Flash, reasoning off
    h, b, dt = call("02-flash-plain", key, "POST", "/chat/completions", {
        "model": FLASH, "max_tokens": 16, "reasoning_effort": "none",
        "messages": [{"role": "user", "content": "Reply with exactly: OK"}]})
    print(f"\n  reply: {b['choices'][0]['message'].get('content')!r}")
    report("02-flash-plain", FLASH, b, dt, h)

    # 3. forced tool call, Flash
    h, b, dt = call("03-flash-tool", key, "POST", "/chat/completions", {
        "model": FLASH, "max_tokens": 200, "reasoning_effort": "none",
        "tools": WEATHER_TOOL,
        "tool_choice": {"type": "function", "function": {"name": "get_weather"}},
        "messages": [{"role": "user", "content": "What's the weather in Paris?"}]})
    tcs = b["choices"][0]["message"].get("tool_calls") or []
    print(f"\n  tool_calls: {len(tcs)}; " + "; ".join(check_tool_call(t) for t in tcs))
    print(f"  finish_reason: {b['choices'][0].get('finish_reason')}")
    report("03-flash-tool", FLASH, b, dt)

    # 4. auto tool call, Large v2 (GLM), low reasoning
    h, b, dt = call("04-large-tool", key, "POST", "/chat/completions", {
        "model": LARGE, "max_tokens": 1200, "reasoning_effort": "low",
        "tools": WEATHER_TOOL,
        "messages": [{"role": "user", "content": "Use the tool to get the weather in Paris."}]})
    msg = b["choices"][0]["message"]
    tcs = msg.get("tool_calls") or []
    print(f"\n  tool_calls: {len(tcs)}; " + "; ".join(check_tool_call(t) for t in tcs))
    print(f"  finish_reason: {b['choices'][0].get('finish_reason')}; "
          f"reasoning_content chars: {len(msg.get('reasoning_content') or '')}")
    report("04-large-tool", LARGE, b, dt)

    # 5 + 6. streamed tool calls, Flash then Large v2
    for name, model, extra in (("05-flash-stream-tool", FLASH, {"reasoning_effort": "none"}),
                               ("06-large-stream-tool", LARGE, {"reasoning_effort": "low"})):
        payload = {"model": model, "max_tokens": 1200, "stream": True,
                   "stream_options": {"include_usage": True}, "tools": WEATHER_TOOL,
                   "messages": [{"role": "user", "content": "Use the tool to get the weather in Tokyo."}]}
        payload.update(extra)
        h, b, dt = call(name, key, "POST", "/chat/completions", payload, stream=True)
        acc, usage, n_deltas = {}, None, 0
        for ch in b["chunks"]:
            if ch.get("usage"):
                usage = ch["usage"]
            for c in ch.get("choices", []):
                for tc in (c.get("delta") or {}).get("tool_calls") or []:
                    n_deltas += 1
                    slot = acc.setdefault(tc.get("index", 0), {"function": {"name": "", "arguments": ""}})
                    fn = tc.get("function") or {}
                    slot["function"]["name"] += fn.get("name") or ""
                    slot["function"]["arguments"] += fn.get("arguments") or ""
        print(f"\n  streamed tool-call deltas: {n_deltas}; "
              + "; ".join(check_tool_call(t) for t in acc.values()) if acc else "\n  no tool call streamed")
        report(name, model, {"usage": usage}, dt)

    # 7 + 8. cache check: identical ~2k-token prefix twice, with cache hints
    filler = " ".join(f"Rule {i}: keep answers short and exact." for i in range(250))
    sess = "obl-probe-" + str(int(time.time()))
    for name in ("07-cache-first", "08-cache-second"):
        h, b, dt = call(name, key, "POST", "/chat/completions", {
            "model": FLASH, "max_tokens": 8, "reasoning_effort": "none",
            "prompt_cache_key": sess,
            "messages": [{"role": "system", "content": filler},
                         {"role": "user", "content": "Reply with exactly: OK"}]},
            extra_headers={"x-abliteration-session-id": sess})
        report(name, FLASH, b, dt)
        time.sleep(2)

    print(f"\nTOTAL estimated spend: ${spent:.5f}")
    print(f"Raw responses saved to {OUT}")


if __name__ == "__main__":
    main()
