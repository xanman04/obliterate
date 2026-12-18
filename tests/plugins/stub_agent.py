#!/usr/bin/env python3
"""tests/stub_provider/server.py plus one scenario, `agent-script`, for plugin tests.
Requests that carry tools (the agent loop) consume STUB_AGENT_SCRIPT (JSON list of
{"content"?, "tool_calls"?:[{"name","arguments"}]}) in order, then answer "done" forever.
Requests without tools (titles, summaries) get the normal echo answer, so they cannot steal script steps.
Same arguments as server.py; the first stdout line is the base URL."""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "stub_provider"))
import server  # noqa: E402

_orig = server.make_plan
_pos = {"i": 0}


def make_plan(cfg, scenario, body):
    if scenario != "agent-script":
        return _orig(cfg, scenario, body)
    if not body.get("tools"):
        return _orig(cfg, "echo", body)
    steps = json.loads(Path(os.environ["STUB_AGENT_SCRIPT"]).read_text())
    with cfg.lock:
        i = _pos["i"]
        _pos["i"] += 1
    if i >= len(steps):
        return dict(content="done", reasoning=None, tool_calls=[], finish_reason="stop")
    return server.plan_from_script(steps[i])


server.make_plan = make_plan
server.SCENARIOS.add("agent-script")

if __name__ == "__main__":
    server.main()
