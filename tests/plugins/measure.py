#!/usr/bin/env python3
"""Measures the base prompt (system text + tool schemas, bytes and ~tokens = bytes/4) for main, scout and utility (title),
and the effect of obl-memory and obl-lean compact_base. Prints a table; real numbers from the stub's request log."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness as h
from harness import Case, sys_text


def sizes(req):
    b = req["body"]
    s = len(sys_text(req).encode())
    t = len(json.dumps(b.get("tools") or [], separators=(",", ":")).encode()) if b.get("tools") else 0
    return s, t


def measure(name, **kw):
    mem = kw.pop("notes", 0)
    c = Case(name, **kw)
    for i in range(mem):
        (c.dir / f"mem/note-{i:02d}.md").write_text(
            f"---\nname: note-{i:02d}\ndescription: A typical one-line description of a saved fact number {i}\ntype: project\n---\n\nbody\n")
    out = {}
    c.run("hello", agent="main")
    reqs = c.requests()
    main = [r for r in reqs if r["body"].get("tools")][0]
    title = [r for r in reqs if not r["body"].get("tools")][0]
    out["main"] = sizes(main)
    out["utility(title)"] = sizes(title)
    n = len(reqs)
    c.run("hello", agent="scout")
    sc = [r for r in c.requests()[n:] if r["body"].get("tools")][0]
    out["scout"] = sizes(sc)
    c.stop()
    return out


def main():
    h.SCRATCH.mkdir(parents=True, exist_ok=True)
    cfgs = [
        ("none", dict(plugins=())),
        ("memory (0 notes)", dict(plugins=("obl-memory",))),
        ("memory (20 notes)", dict(plugins=("obl-memory",), notes=20)),
        ("lean defaults", dict(plugins=("obl-lean",))),
        ("lean compact_base", dict(plugins=("obl-lean",), lean={"compact_base": True})),
    ]
    res = {}
    for i, (label, kw) in enumerate(cfgs):
        res[label] = measure(f"measure{i}", **kw)
    print(f"{'config':22} {'agent':15} {'system B':>9} {'tools B':>8} {'total B':>8} {'~tokens':>8}")
    for label, r in res.items():
        for agent, (s, t) in r.items():
            print(f"{label:22} {agent:15} {s:9d} {t:8d} {s + t:8d} {(s + t) // 4:8d}")
    json.dump(res, open(h.SCRATCH / "measure.json", "w"), indent=1)


if __name__ == "__main__":
    main()
