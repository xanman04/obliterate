#!/usr/bin/env python3
"""Paid probe (about $0.01 at most): does max_tokens also bound reasoning tokens?

Requires --live. Reuses probe_live.py's key handling (the key is never printed or saved).
Every request is priced at its worst case (prompt bytes in, max_tokens out) before it is sent, and the run
stops before that total would pass CAP_USD. Responses are saved to tests/replay/probe/, scrubbed of ids, times and
rate-limit values by probe_live.save().
"""
import json
import sys

import probe_live as p

CAP_USD = 0.01
HARD = ("Find every positive integer n below 5000 for which n^2 + n + 41 is composite and n + 2 is prime. "
        "Reason carefully step by step before answering.")
CASES = [  # name, model, effort, max_tokens, stream
    ("09-reason-large-high", p.LARGE, "high", 300, False),
    ("10-reason-large-high-stream", p.LARGE, "high", 500, True),
    ("11-reason-large-max", p.LARGE, "max", 300, False),
    ("12-reason-flash-high", p.FLASH, "high", 300, False),
]


def main():
    if "--live" not in sys.argv:
        sys.exit("refusing to run without --live (this costs about $0.01)")
    key, worst = p.load_key(), 0.0
    for name, model, effort, cap, stream in CASES:
        pin, _, pout = p.PRICES[model]
        worst += ((len(HARD) + 256) * pin + cap * pout) / 1e6
        if worst > CAP_USD:
            sys.exit(f"stopping before {name}: worst case would pass ${CAP_USD}")
        body = {"model": model, "max_tokens": cap, "reasoning_effort": effort,
                "messages": [{"role": "user", "content": HARD}]}
        if stream:
            body.update(stream=True, stream_options={"include_usage": True})
        _, b, dt = p.call(name, key, "POST", "/chat/completions", body, stream=stream)
        if stream:
            usage = next((c["usage"] for c in reversed(b["chunks"]) if c.get("usage")), {})
            parts = [c["choices"][0] for c in b["chunks"] if c.get("choices")]
            think = "".join((x.get("delta") or {}).get("reasoning_content") or "" for x in parts)
            text = "".join((x.get("delta") or {}).get("content") or "" for x in parts)
            fin = next((x["finish_reason"] for x in parts if x.get("finish_reason")), None)
        else:
            usage, ch = b.get("usage") or {}, b["choices"][0]
            think = ch["message"].get("reasoning_content") or ch["message"].get("reasoning") or ""
            text, fin = ch["message"].get("content") or "", ch.get("finish_reason")
        out = usage.get("completion_tokens")
        p.spent += p.cost(model, usage)
        print(f"{name}: cap={cap} completion_tokens={out} finish={fin} reasoning_chars={len(think)} "
              f"content_chars={len(text)} details={json.dumps(usage.get('completion_tokens_details'))} "
              f"bounded={out is not None and out <= cap} {dt:.1f}s")
    print(f"spend ${p.spent:.5f} (worst case ${worst:.5f})")


if __name__ == "__main__":
    main()
