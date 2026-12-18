#!/usr/bin/env python3
"""Spend ledger for obl's model bridge (Python 3 standard library only).

The bridge (launcher/ledger_proxy.py) runs in the launcher, OUTSIDE the sandbox, and asks the ledger before every
request it forwards:

    adm = ledger.admit(Req(body=raw_request_bytes), wait=60)     # check() is the same without waiting
    if not adm.allowed:
        reply(adm.status, adm.body_bytes())                      # refused: nothing is forwarded
    else:
        send(adm.body)                                           # the rewritten body, never the original bytes
        ...
        adm.finish(status, tap)                                  # price the reported usage (or adm.cancel(): never sent)

ENFORCEMENT IS ESTIMATE-BASED. The provider's tokenizer is unpublished, so nobody outside it knows a request's price in
advance. The hard backstop is the spend cap set on the key at the provider. Within that, every request gets two prices:

- `est`: what it probably costs (text at about 3.5 bytes per token, a prefix the provider recently cached at the
  cache price), plus its whole output cap. Settled spend + all open `est` must stay within the limit L.
- `worst`: the most it can cost under the assumptions below (one token per byte, nothing cached, the whole output cap).
  Settled spend + all open `worst` must stay within HARD_FACTOR * L.

Both are checked in one step under an exclusive file lock, and a settled request is booked at no more than its `worst`,
so whatever is sent (parallel floods, dense text, cache misses, dropped connections):

    real spend <= settled + sum(open worst) <= HARD_FACTOR * L        (1.5 * L; per session and per day)

ASSUMPTIONS behind that bound (each is provider behaviour, not something the ledger can enforce):
 A0 The usage a complete reply reports is what the provider bills.
 A1 A prompt has at most one token per UTF-8 byte (the larger of raw and NFC/NFKC-normalised), plus 32 per message, 64
    per tool and 256 fixed. True for byte-level BPE; checked against the recorded probes (tests/ledger/test_ledger.py).
 A2 The same prefix, model and settings always count the same number of tokens. So once the provider has reported the
    size of a prompt, a later request starting with the identical messages needs the byte bound only for what it adds.
    Second net if this is wrong: a remembered size is never taken as less than 1 token per KNOWN_BYTES bytes, and all
    are forgotten when any reply costs more than its `worst`. A provider that counts a prefix low once and then bills it
    at a token per byte could still reach HARD_FACTOR * KNOWN_BYTES = 6 * L. We know of no way for the
    sandbox to cause that: a prompt ending in an assistant message, which a template might count only in part, is never
    remembered.
 A3 max_tokens bounds all billed output INCLUDING reasoning tokens. Measured 2026-12-17 on Large v2 only (effort high
    and max, streamed and not: completion_tokens == max_tokens == reasoning_tokens, finish_reason "length";
    tests/replay/probe/09..11). NOT tested: Flash v2 at high effort, or caps above 500 tokens.
 A4 A response with an error status is not billed, except gateway timeouts (408, 504, 524), which are booked at `worst`.
A response that reports more than its `worst` is booked as reported and flagged (`over` in the ledger line, `over_bound`
in status.json): that means A1, A2 or A3 is wrong.

Other rules:
- Limits are keyed on the launcher-assigned session id given to the constructor, never on anything in a request. The day
  limit (local calendar day) is shared by all processes through the one file.
- The ledger is append-only JSONL. Totals are re-read from it under the lock on every check, never cached at startup.
- A `reserve` line is written before a request is sent, a `settle` line after it. If the launcher dies in between, the
  reservation stays counted at its `worst` (the request may well have been billed). It counts only towards the day it
  was made and the session that made it, so it is gone at midnight at the latest and never touches a later session;
  `obl spend approve --day` lifts the day limit sooner.
- Fail closed: unreadable, unwritable, replaced, shrunk or corrupt ledger -> the request is refused (503). A reply
  without usable usage (missing, garbled, non-finite, absurdly large) is booked at `worst`, and a reply that was cut off
  before its final usage at no less than `worst`, even if it reported running usage.
- Overrides come only from the launcher side: constructor arguments and the approval file next to the ledger, written
  by `approve` from the user's terminal. The ledger directory must not be writable (or visible) in the sandbox.
- status.json is replaced atomically in a `status/` directory of its own (nothing else is ever in it), which the
  launcher mounts read-only for the UI. `approve` updates it at once; `refresh()`, which the bridge calls every second,
  rewrites it when the day or the approvals change.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import math
import os
import pwd
import re
import sys
import tempfile
import threading
import time
import tomllib
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path

WARN_AT = 0.8
HARD_FACTOR = 1.5          # worst-case exposure may reach this multiple of a limit, never more
OUTPUT_SHARE = 0.25        # one request's output cap takes at most this share of what is affordable ...
OUTPUT_EASY = 4096         # ... but never has to go below this while it is affordable
OUTPUT_FLOOR = 256         # below this a reply is useless: refuse instead
OUTPUT_PATIENT = 1024      # while other requests are running, wait rather than start with a smaller cap than this
CACHE_FRESH = 600.0        # seconds a reported cache entry is expected to last (estimate only; the bound ignores it)
ASCII_BYTES_PER_TOKEN = 3.5  # the recorded probes show 4.3 on prose; code is denser
OTHER_BYTES_PER_TOKEN = 2.0
PER_MESSAGE, PER_TOOL, FIXED = 32, 64, 256   # worst-case tokens the chat template may add
DEFAULT_OUTPUT_CAP = 64000
DEFAULT_CONTEXT = 1_048_576
KNOWN_BYTES = 4            # a remembered prompt size is never taken as fewer tokens than bytes / this
CAL_MAX = 20000            # remembered prompt sizes
MAX_MESSAGES = 20000
LOCK_TIMEOUT = 15.0
TIMEOUT_STATUSES = (408, 504, 524)
SESSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


# ------------------------------------------------------------------ profile

@dataclass
class Price:
    input: float
    output: float
    cache_read: float
    cache_write: float
    output_limit: int = DEFAULT_OUTPUT_CAP
    context: int = DEFAULT_CONTEXT
    efforts: tuple = ()

    @property
    def worst_input(self) -> float:
        return max(self.input, self.cache_write, self.cache_read)


@dataclass
class Profile:
    prices: dict[str, Price]
    limits: dict[str, float]  # {"session": usd, "day": usd}

    @classmethod
    def from_toml(cls, path) -> "Profile":
        return cls.from_dict(tomllib.loads(Path(path).read_text()))

    @classmethod
    def from_dict(cls, doc: dict) -> "Profile":
        """A parsed provider profile (providers/*.toml)."""
        prices = {}
        for mid, m in doc["models"].items():
            c = m["cost"]
            vals = [float(c[k]) for k in ("input", "output", "cache_read", "cache_write")]
            if not all(math.isfinite(v) and v >= 0 for v in vals) or not (vals[0] > 0 and vals[1] > 0):
                raise ValueError(f"provider profile: bad price for {mid}")
            prices[mid] = Price(*vals, int(m.get("output", DEFAULT_OUTPUT_CAP)), int(m.get("context", DEFAULT_CONTEXT)),
                                tuple(m.get("efforts", ())))
        if not prices:
            raise ValueError("provider profile: no models")
        lim = doc.get("limits", {})
        return cls(prices, {"session": float(lim.get("session", 0.5)), "day": float(lim.get("day", 1.0))})

    def price(self, model: str | None) -> Price:
        """Price of a model; an unknown model is priced like the most expensive known one (never free). Requests for
        unknown models are refused before they get here."""
        if model in self.prices:
            return self.prices[model]
        return max(self.prices.values(), key=lambda p: p.input + p.output)


# ------------------------------------------------------------------ request

class BadRequest(Exception):
    """The request can't be metered, so it is not sent."""


@dataclass
class Req:
    body: bytes
    headers: dict = field(default_factory=dict)  # kept for callers; the ledger never reads them


def _pairs(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise BadRequest("the request has a duplicate JSON key")
    return d


def dumps(v) -> str:
    return json.dumps(v, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def wire(s: str) -> bytes:
    # A lone surrogate (an emoji cut in half by a client) has no UTF-8 form; it becomes "?".
    return s.encode("utf-8", "replace")


def worst_tokens(s: str) -> int:
    """A1: bytes of the text, allowing for a tokenizer that normalises first (some characters expand)."""
    if s.isascii():
        return len(s)
    return max(len(wire(s)), *(len(wire(unicodedata.normalize(f, s))) for f in ("NFC", "NFKC")))


def worst_struct(v) -> int:
    """Like worst_tokens for JSON a chat template may print again with spaces after separators or with \\u escapes."""
    s = dumps(v)
    return max(worst_tokens(s), len(json.dumps(v, separators=(",", ":")))) + s.count(",") + s.count(":")


def likely_tokens(s: str) -> float:
    if s.isascii():
        return len(s) / ASCII_BYTES_PER_TOKEN
    ascii_n = len(s.encode("ascii", "ignore"))
    return ascii_n / ASCII_BYTES_PER_TOKEN + (len(wire(s)) - ascii_n) / OTHER_BYTES_PER_TOKEN


# Only these fields are forwarded. Everything else is dropped: it is either useless to the agent or a way to be billed
# outside max_tokens (n, best_of, logprobs, web_search_options, audio, modalities, plugins, custom chat templates ...).
FORWARDED = ("model", "messages", "tools", "tool_choice", "parallel_tool_calls", "response_format", "reasoning_effort",
             "temperature", "top_p", "top_k", "frequency_penalty", "presence_penalty", "repetition_penalty", "stop", "seed",
             "stream", "stream_options", "prompt_cache_key")
NEUTRAL = ("stream", "stream_options", "prompt_cache_key")  # no effect on the prompt's tokens


@dataclass
class Prepared:
    """A validated request with its price bounds, before the output cap is known."""
    fields: dict
    model: str
    price: Price
    stream: bool
    requested: int             # output tokens asked for, at most the model's limit
    worst_new: list[int]       # worst-case tokens: [everything but the messages, message 1, message 2, ...]
    likely_new: list[float]
    chain: list[str]           # chain[i] identifies model + settings + the first i messages
    neutral: int

    def body(self, cap: int) -> bytes:
        # max_tokens is the field the probes proved to be honoured; max_completion_tokens (what OpenCode sends) is dropped.
        return wire(dumps({**self.fields, "max_tokens": cap}))


def _function(f) -> dict:
    if not isinstance(f, dict) or not isinstance(f.get("name"), str):
        raise BadRequest("a tool without a name")
    return f


def _message(m: dict) -> dict:
    """Only the fields the engine sends (upstream packages/ai/src/protocols/openai-chat.ts, lowerMessage) are kept, so
    nothing unknown (audio, images, ...) can be billed on the side."""
    if m.get("role") not in ("system", "developer", "user", "assistant", "tool"):
        raise BadRequest("unknown message role")
    out = {"role": m["role"], "content": _content(m.get("content"))}
    for k in ("name", "tool_call_id", "reasoning_content", "reasoning"):
        if isinstance(m.get(k), str):
            out[k] = m[k]
    calls = m.get("tool_calls")
    if isinstance(calls, list) and calls:
        out["tool_calls"] = []
        for t in calls:
            f = _function(t.get("function") if isinstance(t, dict) else None)
            a = f.get("arguments", "{}")
            out["tool_calls"].append({"id": str(t.get("id", "")), "type": "function",
                                      "function": {"name": f["name"], "arguments": a if isinstance(a, str) else dumps(a)}})
    return out


def _content(c):
    """Images, audio and files are billed by rules the ledger can't bound (a short URL can be thousands of tokens), so
    each such part becomes a note. Refusing instead would brick a session that has one in its history."""
    if not isinstance(c, list):
        if c is not None and not isinstance(c, str):
            raise BadRequest("message content must be text")
        return c
    parts = []
    for p in c:
        if isinstance(p, dict) and p.get("type") == "text" and isinstance(p.get("text"), str):
            parts.append({"type": "text", "text": p["text"]})
        else:
            kind = p.get("type") if isinstance(p, dict) else None
            kind = kind if isinstance(kind, str) and re.fullmatch(r"[a-z_]{1,20}", kind) else "attachment"
            parts.append({"type": "text", "text": f"[{kind} left out: only text can be sent to this model]"})
    return parts


def prepare(body: bytes, profile: Profile) -> Prepared:
    try:
        j = json.loads(body, object_pairs_hook=_pairs)
        if not isinstance(j, dict):
            raise BadRequest("the request body must be a JSON object")
        model = j.get("model")
        if not isinstance(model, str) or model not in profile.prices:
            raise BadRequest("unknown model: only models in the provider profile have a known price")
        msgs = j.get("messages")
        if not isinstance(msgs, list) or not msgs or not all(isinstance(m, dict) for m in msgs):
            raise BadRequest("messages must be a non-empty list of objects")
        if len(msgs) > MAX_MESSAGES:
            raise BadRequest("too many messages")
        price = profile.prices[model]
        caps = [v for v in (j.get("max_tokens"), j.get("max_completion_tokens"))
                if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 1]
        requested = int(min(max(caps), price.output_limit)) if caps else price.output_limit

        f = {k: j[k] for k in FORWARDED if j.get(k) is not None}
        f["messages"] = msgs = [_message(m) for m in msgs]
        stream = j.get("stream") is True
        f.pop("stream", None), f.pop("stream_options", None)
        if stream:  # always ask for usage: without it the reply could only be booked at its worst case
            f["stream"], f["stream_options"] = True, {"include_usage": True}
        if not isinstance(f.get("prompt_cache_key", ""), str) or len(f.get("prompt_cache_key", "")) > 256:
            del f["prompt_cache_key"]
        tools = f.pop("tools", None)
        if tools is not None:  # "function" only: other types run (and bill) on the provider's side
            tools = [{"type": "function", "function": {k: v for k, v in _function(t.get("function")).items() if k in ("name", "description", "parameters", "strict")}}
                     for t in tools if isinstance(t, dict) and t.get("type") == "function"] if isinstance(tools, list) else []
        if tools:
            f["tools"] = tools
        else:
            f.pop("tool_choice", None), f.pop("parallel_tool_calls", None)
        if price.efforts and f.get("reasoning_effort") not in price.efforts:
            f["reasoning_effort"] = price.efforts[0]  # never the provider's unknown default

        fixed = {k: v for k, v in f.items() if k not in NEUTRAL and k != "messages"}
        neutral = len(wire(dumps({k: v for k, v in f.items() if k in NEUTRAL})))
        worst = [worst_struct(fixed) + neutral + PER_TOOL * len(tools or ()) + FIXED]
        likely = [likely_tokens(dumps(fixed)) + 20 * len(tools or ()) + 150.0]
        h = hashlib.sha256(json.dumps(fixed, sort_keys=True).encode())
        chain = [h.hexdigest()[:32]]
        for m in msgs:
            s = dumps(m)
            h.update(b"\0" + wire(s))
            chain.append(h.hexdigest()[:32])
            extra = worst_struct(m["tool_calls"]) - worst_tokens(dumps(m["tool_calls"])) if m.get("tool_calls") else 0
            worst.append(worst_tokens(s) + 1 + extra + PER_MESSAGE)
            likely.append(likely_tokens(s) + 8)
    except BadRequest:
        raise
    except (ValueError, RecursionError, OverflowError, TypeError) as e:  # bad JSON, NaN/Infinity, absurd nesting or numbers
        raise BadRequest(f"the request is not usable JSON ({type(e).__name__})") from None
    return Prepared(f, model, price, stream, requested, worst, likely, chain, neutral)


# ------------------------------------------------------------------ usage

def _num(v) -> float:
    """Never raises; usage is validated by valid_usage first, this is the second net."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v < 0:
        return 0.0
    return float(min(v, 10 ** 12))


def usage_cost(usage: dict, price: Price) -> tuple[float, dict]:
    """OpenAI-compatible usage -> (USD, tokens). prompt_tokens includes cached and cache-creation tokens;
    completion_tokens includes reasoning (priced as output, like upstream)."""
    def part(name):
        d = usage.get(name)
        return d if isinstance(d, dict) else {}
    def share(d, name, whole):  # a part larger than the whole is nonsense and counts as 0, never as "all cached"
        v = _num(d.get(name))
        return v if v <= whole else 0.0
    prompt, comp = _num(usage.get("prompt_tokens")), _num(usage.get("completion_tokens"))
    read = share(part("prompt_tokens_details"), "cached_tokens", prompt)
    write = min(share(part("prompt_tokens_details"), "created_cache_tokens", prompt), prompt - read)
    fresh = prompt - read - write
    rd = share(part("completion_tokens_details"), "reasoning_tokens", comp)
    cost = (fresh * price.input + read * price.cache_read + write * price.cache_write + comp * price.output) / 1e6
    return cost, {"input": int(fresh), "cache_read": int(read), "cache_write": int(write), "output": int(comp - rd), "reasoning": int(rd)}


def valid_usage(u, most: int = 10 ** 7) -> bool:
    """Finite, non-negative and not absurd (more tokens than `most`, normally the model's context)."""
    return isinstance(u, dict) and all(
        isinstance(u.get(k), (int, float)) and not isinstance(u.get(k), bool) and 0 <= u[k] <= most
        for k in ("prompt_tokens", "completion_tokens"))


class UsageTap:
    """Feed it the response bytes as they are forwarded; it keeps the last usage object. Non-streaming: the whole
    JSON body. Streaming: SSE `data:` lines are scanned as they arrive. Both buffers are capped. `final` says that the
    usage is the closing one (in a chunk without choices, as recorded from the provider, or followed by [DONE]) and not
    a running count."""

    MAX = 16 * 1024 * 1024

    def __init__(self, stream: bool):
        self.stream = stream
        self.usage = None
        self.final = False
        self._buf = bytearray()
        self._overflow = False

    def feed(self, data: bytes):
        self._buf += data
        if self.stream and b"\n" in data:
            *lines, rest = bytes(self._buf).split(b"\n")
            self._buf = bytearray(rest)
            for ln in lines:
                self._line(ln)
        if len(self._buf) > self.MAX:
            self._overflow = True
            self._buf.clear()
            self.usage, self.final = None, False

    def _keep(self, raw: bytes):
        try:
            j = json.loads(raw)
            u, last = j.get("usage"), not self.stream or not j.get("choices")  # a whole JSON body is final by itself
        except (ValueError, AttributeError, RecursionError):
            u, last = False, False  # unreadable: whatever was known before no longer holds
        if u is not None:
            self.usage = u if valid_usage(u) else None
            self.final = last and self.usage is not None

    def _line(self, ln: bytes):
        ln = ln.strip()
        if ln.startswith(b"data:"):
            if b'"usage"' in ln:
                self._keep(ln[5:])
            elif ln[5:].strip() == b"[DONE]":
                self.final = self.usage is not None

    def finish(self):
        if self._buf and not self._overflow:
            self._line(bytes(self._buf)) if self.stream else self._keep(bytes(self._buf))
        self._buf.clear()
        return self.usage


# ------------------------------------------------------------------ ledger

def default_ledger_dir() -> str:
    """The real user's ~/.local/state/obl/ledger, from the password database (not $HOME or $XDG_STATE_HOME,
    which the sandbox may redirect)."""
    return os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".local", "state", "obl", "ledger")


def _process_tag(pid: int) -> str | None:
    """pid + start time + boot, so a reused pid is not mistaken for the process that made a reservation."""
    try:
        start = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()[:8]
    except (OSError, IndexError):
        return None
    return f"{pid}:{start}:{boot}"


class LedgerError(Exception):
    pass


def _open_locked(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    f = os.fdopen(os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600), "r+b", buffering=0)
    end = time.monotonic() + LOCK_TIMEOUT
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return f
        except OSError as e:
            if e.errno not in (errno.EAGAIN, errno.EACCES, errno.EINTR) or time.monotonic() > end:
                f.close()
                raise LedgerError("the ledger stayed locked") from None
            time.sleep(0.005)


def _put_status(status_path: Path, ledger_dir: Path, doc: dict):
    """Replace status.json atomically. The temporary file is made outside its directory, which holds nothing else."""
    tmp = None
    try:
        status_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        for where in (ledger_dir, status_path.parent):  # the second only if status/ is on another file system
            fd, tmp = tempfile.mkstemp(dir=where, prefix=".status-")
            with os.fdopen(fd, "w") as w:
                json.dump(doc, w)
            os.chmod(tmp, 0o644)
            try:
                os.replace(tmp, status_path)
                return
            except OSError as e:
                if e.errno != errno.EXDEV:
                    raise
                os.unlink(tmp)
    except OSError:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)


@dataclass
class Admission:
    allowed: bool
    status: int = 200
    error: dict | None = None
    id: str = ""
    stream: bool = False
    body: bytes = b""            # what to forward
    cap: int = 0                 # the output cap in it
    est: float = 0.0
    worst: float = 0.0
    busy: bool = False           # refused only because of requests that are still running: worth waiting for
    _ledger: "Ledger | None" = None
    _meta: dict = field(default_factory=dict)
    _done: bool = False

    def body_bytes(self) -> bytes:
        return json.dumps({"error": self.error}).encode()

    def finish(self, status: int, tap: UsageTap | None = None, aborted: bool = False):
        """Settle: book the reported usage, or `worst` if it is unknown. `aborted`: the reply did not arrive completely.
        Usage that was not the final one is only a lower bound, also when the stream then ended in good order. Never raises, settles once. Returns the record."""
        if not self.allowed or self._ledger is None or self._done:
            return None
        self._done = True
        usage = tap.finish() if tap else None
        return self._ledger._settle(self, status, usage, aborted, partial=not getattr(tap, "final", False))

    def cancel(self):
        """The request was never sent (no connection to the provider): release the reservation at $0."""
        if not self.allowed or self._ledger is None or self._done:
            return None
        self._done = True
        return self._ledger._settle(self, 0, None, False, unsent=True)


class Ledger:
    def __init__(self, path, profile: Profile, limits: dict | None = None, session: str = "", override: bool = False,
                 override_file=None, status_path=None, clock=time.time, command: str = "obl"):
        if not isinstance(session, str) or not SESSION_RE.fullmatch(session):
            raise ValueError("session must be the launcher-assigned id (letters, digits, . _ -)")
        self.limits = {k: float((limits or profile.limits)[k]) for k in ("session", "day")}
        if not all(math.isfinite(v) and v > 0 for v in self.limits.values()):
            raise ValueError("spend limits must be finite and above 0")
        self.path = Path(path)
        self.profile = profile
        self.session = session
        self.override = override
        self.command = command
        self.override_file = Path(override_file) if override_file else self.path.parent / "override"
        self.status_path = Path(status_path) if status_path else self.path.parent / "status" / "status.json"
        self.clock = clock
        self._tag = _process_tag(os.getpid())
        self._last_block = 0.0
        self._status_seen = None
        self._parse = threading.Lock()  # one body at a time: parsing a few MB of hostile JSON takes a lot of memory
        self._offset = 0
        self._ino = None
        self.settled_day: dict[str, float] = {}
        self.settled_root: dict[str, float] = {}
        self.open: dict[str, dict] = {}  # unsettled reservations
        self.cal: dict[str, tuple] = {}  # prompt chain id -> (prompt tokens, cached tokens, when), as reported
        self.bad = 0
        self.over = 0
        self.last_seen: dict[str, float] = {}

    @property
    def status_dir(self) -> Path:
        return self.status_path.parent

    @classmethod
    def from_env(cls, profile_path, env=None) -> "Ledger":
        """Launcher-side construction from the launcher's own environment: OBL_LEDGER_DIR, OBL_SESSION_ID (made up if
        missing), OBL_LIMIT_SESSION, OBL_LIMIT_DAY, OBL_SPEND_OVERRIDE."""
        env = os.environ if env is None else env
        prof = Profile.from_toml(profile_path)
        # XDG_STATE_HOME is deliberately ignored: the sandbox points it at per-project, sandbox-writable dirs.
        base = env.get("OBL_LEDGER_DIR") or default_ledger_dir()
        limits = dict(prof.limits)
        for k, name in (("session", "OBL_LIMIT_SESSION"), ("day", "OBL_LIMIT_DAY")):
            try:
                v = float(env.get(name, ""))
                if v > 0 and math.isfinite(v):
                    limits[k] = v
            except ValueError:
                pass
        return cls(Path(base) / "ledger.jsonl", prof, limits, session=env.get("OBL_SESSION_ID") or "run-" + uuid.uuid4().hex[:12],
                   override=env.get("OBL_SPEND_OVERRIDE") == "1")

    # -- the file (always under the lock)
    class _Locked:
        def __init__(self, lg):
            self.lg = lg

        def __enter__(self):
            self.f = _open_locked(self.lg.path)
            try:
                self.lg._sync(self.f)
            except BaseException:
                self.f.close()
                raise
            return self.f

        def __exit__(self, *a):
            self.f.close()  # releases the lock: every open() has its own

    def _sync(self, f):
        """Apply every complete line added since the last time."""
        st = os.fstat(f.fileno())
        if self._ino is not None and ((st.st_dev, st.st_ino) != self._ino or st.st_size < self._offset):
            raise LedgerError("the ledger file was replaced or shrank")
        self._ino = (st.st_dev, st.st_ino)
        f.seek(self._offset)
        data = f.read()
        end = data.rfind(b"\n") + 1
        for raw in data[:end].split(b"\n"):
            if not raw.strip():
                continue
            try:
                self._apply(json.loads(raw))
            except (ValueError, KeyError, TypeError, OverflowError, AttributeError, RecursionError):
                self.bad += 1
        self._offset += end

    @staticmethod
    def _usd(v) -> float:
        v = float(v)
        if not math.isfinite(v) or v < 0:
            raise ValueError("bad amount")
        return v

    def _apply(self, r: dict):
        t = r["t"]
        if t == "reserve":
            est = self._usd(r["est"])
            self.open[r["id"]] = {"day": r["day"], "root": r["root"], "est": est, "worst": self._usd(r.get("worst", est)), "own": r.get("own")}
        elif t == "settle":
            c = self._usd(r["cost"])
            self.open.pop(r["id"], None)
            self.settled_day[r["day"]] = self.settled_day.get(r["day"], 0.0) + c
            self.settled_root[r["root"]] = self.settled_root.get(r["root"], 0.0) + c
            self.last_seen[r["root"]] = float(r.get("ts", 0))
            if r.get("over"):
                self.over += 1
                self.cal.clear()
            if r.get("cal"):
                h, tokens, cached = r["cal"]
                self.cal.pop(h, None)
                self.cal[h] = (int(tokens), int(cached), float(r.get("ts", 0)))
                while len(self.cal) > CAL_MAX:
                    del self.cal[next(iter(self.cal))]
        elif t not in ("block", "note"):
            raise ValueError("unknown line type")

    def _append(self, f, rec: dict):
        size = os.fstat(f.fileno()).st_size
        if size > self._offset:
            # Bytes after the last newline: a writer died inside a write. Nobody acted on that line (a request is sent
            # only after its reserve line is complete; a lost settle leaves its reservation open), so drop it.
            os.ftruncate(f.fileno(), self._offset)
        line = (json.dumps(rec, separators=(",", ":")) + "\n").encode()
        try:
            if os.write(f.fileno(), line) != len(line):  # O_APPEND: lands at the end
                raise OSError(errno.ENOSPC, "short write")
            os.fsync(f.fileno())
        except OSError:
            try:
                os.ftruncate(f.fileno(), self._offset)  # leave no half line behind
            except OSError:
                pass
            raise
        self._sync(f)

    # -- totals
    def _alive(self) -> dict:
        """Which owners of open reservations still run. A reservation without a live owner will never settle."""
        out = {}
        for own in {o["own"] for o in self.open.values()}:
            try:
                out[own] = own is not None and (own == self._tag or _process_tag(int(str(own).split(":")[0])) == own)
            except ValueError:
                out[own] = False
        return out

    def _totals(self, scope: str, key: str, alive: dict) -> tuple[float, float, float]:
        """(spent: settled + the worst case of reservations left by dead launchers, live est, live worst)."""
        spent = (self.settled_day if scope == "day" else self.settled_root).get(key, 0.0)
        field_, est, worst = "day" if scope == "day" else "root", 0.0, 0.0
        for o in self.open.values():
            if o[field_] != key:
                continue
            if alive[o["own"]]:
                est, worst = est + o["est"], worst + o["worst"]
            else:
                spent += o["worst"]
        return spent, est, worst

    def spent_day(self, day: str) -> float:
        """Settled spend plus every open reservation at its estimate (worst case if its launcher is gone)."""
        s, est, _ = self._totals("day", day, self._alive())
        return s + est

    def spent_root(self, root: str) -> float:
        s, est, _ = self._totals("session", root, self._alive())
        return s + est

    # -- overrides (launcher side only)
    def _approved(self) -> set[str]:
        """The lines of the approval file: "all", "session ID", "day YYYY-MM-DD"."""
        try:
            return {" ".join(ln.split()) for ln in self.override_file.read_text(errors="replace").splitlines()}
        except OSError:
            return set()

    def _override_for(self, day: str) -> tuple[bool, bool]:
        """(lifts session limit, lifts day limit)."""
        a = self._approved()
        every = self.override or "all" in a
        return every or f"session {self.session}" in a, every or f"day {day}" in a

    def _today(self) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(self.clock()))

    def _seen(self) -> tuple:
        """What status.json depends on besides the ledger."""
        try:
            st = os.stat(self.override_file)
            return self._today(), st.st_mtime_ns, st.st_size
        except OSError:
            return self._today(), 0, 0

    # -- admission
    def _prices(self, p: Prepared, now: float) -> tuple[float, float]:
        """(est, worst) input cost in USD."""
        known = next((i for i in range(len(p.chain) - 1, 0, -1) if p.chain[i] in self.cal), 0)
        if not known:
            worst, likely = sum(p.worst_new) * p.price.worst_input, sum(p.likely_new) * p.price.input
        else:
            tokens, cached, when = self.cal[p.chain[known]]
            worst = (max(tokens, sum(p.worst_new[:known + 1]) / KNOWN_BYTES) + sum(p.worst_new[known + 1:]) + p.neutral + FIXED) * p.price.worst_input
            cached = min(cached, tokens) if 0 <= now - when <= CACHE_FRESH else 0
            likely = cached * p.price.cache_read + (tokens - cached + sum(p.likely_new[known + 1:])) * p.price.input
        return min(likely, worst) / 1e6, worst / 1e6

    @staticmethod
    def _cap(p: Prepared, room_est: float, room_worst: float, e_in: float, w_in: float) -> int:
        """The output cap that fits both budgets (0 if not even the floor does). The fair share applies to the output
        only: input can't be shrunk, and reserving a share of it made long conversations impossible."""
        afford = min(room_est - e_in, room_worst - w_in) * 1e6 / p.price.output
        if not afford > 0:
            return 0
        afford = int(min(afford, p.price.output_limit * 1000))
        cap = min(p.requested, afford, max(int(afford * OUTPUT_SHARE), OUTPUT_EASY))
        return cap if cap >= min(OUTPUT_FLOOR, p.requested) else 0

    def _try(self, p: Prepared, patient: bool, last: bool) -> Admission:
        now = self.clock()
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        with self._Locked(self) as f:
            if self.bad:
                raise LedgerError(f"the ledger has {self.bad} corrupt line(s)")
            e_in, w_in = self._prices(p, now)
            alive = self._alive()
            skip = dict(zip(("session", "day"), self._override_for(day)))
            room_e = room_w = idle_e = idle_w = math.inf
            tight = []
            for scope, key in (("session", self.session), ("day", day)):
                if skip[scope]:
                    continue
                lim = self.limits[scope]
                spent, est, worst = self._totals(scope, key, alive)
                idle_e, idle_w = min(idle_e, lim - spent), min(idle_w, HARD_FACTOR * lim - spent)
                room_e, room_w = min(room_e, lim - spent - est), min(room_w, HARD_FACTOR * lim - spent - worst)
                tight.append((scope, spent, lim, self._cap(p, lim - spent, HARD_FACTOR * lim - spent, e_in, w_in) == 0))
            cap = self._cap(p, room_e, room_w, e_in, w_in)
            alone = self._cap(p, idle_e, idle_w, e_in, w_in)
            if patient and cap < min(alone, OUTPUT_PATIENT):
                cap = 0
            if cap:
                out = cap * p.price.output / 1e6
                rid, est, worst = uuid.uuid4().hex, e_in + out, w_in + out
                self._append(f, {"t": "reserve", "id": rid, "ts": now, "day": day, "root": self.session, "model": p.model,
                                 "cap": cap, "est": est, "worst": worst, "own": self._tag})
                self._write_status(day)
                return Admission(True, 200, None, rid, p.stream, p.body(cap), cap, est, worst, False, self,
                                 {"day": day, "price": p.price, "model": p.model,
                                  # a template may leave part of a trailing assistant message out until something follows it
                                  "chain": None if p.fields["messages"][-1].get("role") == "assistant" else p.chain[-1]})
            if alone and not last:
                return Admission(False, 429, busy=True)
            if now - self._last_block >= 30 or now < self._last_block:  # a flood of refusals must not fill the disk
                self._last_block = now
                self._append(f, {"t": "block", "ts": now, "day": day, "root": self.session,
                                 "why": "busy" if alone else [s for s, _, _, hit in tight if hit]})
            self._write_status(day)
        if alone:
            return Admission(False, 429, {
                "message": f"{self.command}: other requests that are still running hold the rest of the spend allowance. Try again when they finish.",
                "type": "obl_spend_busy", "code": "spend_busy"}, busy=True)
        return Admission(False, 402, self._error(tight, e_in, w_in))

    def check(self, req: Req) -> Admission:
        """Admit or refuse right away."""
        return self.admit(req, 0)

    def admit(self, req: Req, wait: float = 60.0, gone=None, poll: float = 0.1) -> Admission:
        """Admit, refuse, or (for at most `wait` seconds) wait while only running requests stand in the way. `gone()` may
        return True when the client has left; the result is then a refusal. Never raises."""
        try:
            with self._parse:
                p = prepare(req.body, self.profile)
        except BadRequest as e:
            return Admission(False, 400, {"message": f"{self.command}: {e}. The request was not sent.", "type": "invalid_request_error",
                                          "code": "request_refused"})
        end = time.monotonic() + wait
        try:
            while True:
                last = time.monotonic() >= end
                adm = self._try(p, patient=not last, last=last)
                if adm.allowed or not adm.busy or last:
                    return adm
                if gone is not None and gone():
                    return Admission(False, 499, {"message": "client left", "type": "obl_client_gone", "code": "client_gone"})
                time.sleep(min(poll, max(0.0, end - time.monotonic())))
                poll = min(poll * 1.5, 1.0)
        except (OSError, LedgerError, OverflowError, ValueError) as e:
            why = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
            return Admission(False, 503, {
                "message": f"{self.command} spend ledger unavailable, request refused (fail closed): {why}. Fix {self.path}, "
                           "or move it away to start a new one (that forgets today's spend).",
                "type": "obl_ledger_unavailable", "code": "ledger_unavailable"})

    def _error(self, tight, e_in: float, w_in: float) -> dict:
        parts = []
        for scope, spent, lim, hit in tight:
            if hit and spent >= lim - 1e-9:
                parts.append(f"{scope} spend ${spent:.4f} reached the {scope} limit ${lim:.2f}")
            elif hit:
                parts.append(f"this request (about ${e_in:.3f}, at worst ${w_in:.3f}, before any reply) does not fit what is left: "
                             f"{scope} spend ${spent:.4f} of the {scope} limit ${lim:.2f}")
        flags = " and ".join(f"`{self.command} spend approve --session {self.session}`" if s == "session" else f"`{self.command} spend approve --day`"
                             for s, _, _, hit in tight if hit)
        return {
            "message": f"{self.command} spend limit: " + " and ".join(parts) + ". The request was not sent. To continue, run "
                       f"{flags} in a terminal outside the sandbox, or raise the limits in the settings (or OBL_LIMIT_SESSION / OBL_LIMIT_DAY) and restart.",
            "type": "obl_spend_limit", "code": "spend_limit_reached"}

    def _settle(self, adm: Admission, status: int, usage, aborted: bool, unsent: bool = False, partial: bool = False):
        m = adm._meta
        rec = {"t": "settle", "id": adm.id, "ts": self.clock(), "day": m["day"], "root": self.session, "model": m["model"], "status": status,
               "usage": "estimated", "tokens": {}, "cost": adm.worst, "aborted": aborted}
        if unsent:
            rec.update(usage="not-sent", cost=0.0)
        elif valid_usage(usage, m["price"].context):
            cost, tokens = usage_cost(usage, m["price"])
            if partial:
                rec.update(tokens=tokens, cost=max(cost, adm.worst))
            else:
                rec.update(usage="reported", tokens=tokens, cost=cost)
                if m["chain"]:
                    rec["cal"] = [m["chain"], sum(tokens[k] for k in ("input", "cache_read", "cache_write")), tokens["cache_read"] + tokens["cache_write"]]
            if cost > adm.worst * (1 + 1e-9):
                rec["over"] = True  # one of the assumptions A1-A3 does not hold
                rec.pop("cal", None)
        elif status >= 300 and not aborted and status not in TIMEOUT_STATUSES:
            rec.update(usage="error-response", cost=0.0)
        try:
            with self._Locked(self) as f:
                self._append(f, rec)
                self._write_status(self._today())
        except (OSError, LedgerError):
            pass  # the reservation stays open and keeps counting for every reader, so nothing is lost
        return rec

    # -- status file for the UI
    def write_status(self):
        """Rewrite status.json (call once before the sandbox starts). Never raises: it is informational."""
        try:
            with self._Locked(self):
                self._write_status(self._today())
        except (OSError, LedgerError):
            pass

    def refresh(self):
        """Rewrite status.json if a new day began or the approvals changed. Cheap enough to call every second."""
        if self._seen() != self._status_seen:
            self.write_status()

    def _write_status(self, day: str):
        def level(spent, lim, lifted):  # "blocked" means requests are refused, so an approved scope is only "warn"
            r = spent / lim
            return "blocked" if r >= 1 - 1e-9 and not lifted else "warn" if r >= WARN_AT - 1e-9 else "ok"
        self._status_seen = self._seen()
        approved = self._approved()
        lift_d = self._override_for(day)[1]
        alive = self._alive()
        roots = [self.session] + [r for r in sorted(self.last_seen, key=lambda r: -self.last_seen[r]) if r != self.session]
        seen = set(roots)
        roots += [r for r in dict.fromkeys(o["root"] for o in self.open.values() if alive[o["own"]]) if r not in seen]
        sessions = {}
        for r in roots[:50]:
            spent, est, _ = self._totals("session", r, alive)
            sessions[r] = {"spent": spent, "reserved": est, "level": level(spent, self.limits["session"], "all" in approved or f"session {r}" in approved or (self.override and r == self.session))}
        spent, est, _ = self._totals("day", day, alive)
        doc = {
            "updated": self.clock(), "day": day, "limits": self.limits,
            # spent = settled (plus what a crashed launcher left behind); reserved = held by running requests
            "day_spent": spent, "day_reserved": est, "day_level": level(spent, self.limits["day"], lift_d), "sessions": sessions,
            "in_flight": sum(1 for o in self.open.values() if alive[o["own"]]), "override": self.override,
            "corrupt_lines": self.bad, "over_bound": self.over,
        }
        _put_status(self.status_path, self.path.parent, doc)


# ------------------------------------------------------------------ approvals and CLI (run by the user, outside the sandbox)

def approve(ledger_dir, session: str | None = None, day: str | None = None, everything: bool = False) -> str:
    """Lift one session's limit, one day's limit (YYYY-MM-DD or "today"), or both for good. Takes effect at once."""
    if everything:
        line = "all"
    elif session is not None:
        if not SESSION_RE.fullmatch(session):
            raise ValueError("not a session id")
        line = f"session {session}"
    else:
        line = "day " + (time.strftime("%Y-%m-%d") if day in (None, "today") else time.strftime("%Y-%m-%d", time.strptime(day, "%Y-%m-%d")))
    d = Path(ledger_dir)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(d / "override", "a") as f:
        f.write(line + "\n")
    _show_approval(d, line)
    return line


def _show_approval(d: Path, line: str):
    """Update status.json right away; a running launcher rewrites it in full within a second. Display only."""
    path = d / "status" / "status.json"
    if not path.exists():
        return
    try:
        with _open_locked(d / "ledger.jsonl"):
            doc = json.loads(path.read_text())
            for sid, s in doc["sessions"].items():
                if line in ("all", f"session {sid}") and s["level"] == "blocked":
                    s["level"] = "warn"
            if line in ("all", f"day {doc['day']}") and doc["day_level"] == "blocked":
                doc["day_level"] = "warn"
            _put_status(path, d, doc)
    except (OSError, LedgerError, ValueError, KeyError, TypeError, AttributeError):
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="obl spend ledger: status and launcher-side approvals")
    ap.add_argument("--dir", help="ledger directory (default: $OBL_LEDGER_DIR or ~/.local/state/obl/ledger of the real user)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    ap_a = sub.add_parser("approve", help="let a session or the day continue past its limit")
    g = ap_a.add_mutually_exclusive_group(required=True)
    g.add_argument("--session")
    g.add_argument("--day", nargs="?", const="today")
    g.add_argument("--all", action="store_true")
    a = ap.parse_args(argv)
    d = Path(a.dir or os.environ.get("OBL_LEDGER_DIR") or default_ledger_dir())
    if a.cmd == "status":
        p = d / "status" / "status.json"
        print(p.read_text() if p.exists() else "no status yet")
        return 0
    try:
        print("approved: " + approve(d, a.session, a.day, a.all))
    except ValueError as e:
        ap.error(str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
