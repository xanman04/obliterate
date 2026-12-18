#!/usr/bin/env python3
"""obl-memory and obl-lean end-to-end tests: patched obl, headless, against the stub provider. Python stdlib only.
Run via tests/plugins/run.sh. Scratch: .dev/plugins-test (recreated per case)."""
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import harness as h
from harness import Case, check, sys_text

SHELL = lambda cmd: {"tool_calls": [{"name": "shell", "arguments": {"command": cmd, "description": "t"}}]}
def CALL(tool, /, **a):
    return {"tool_calls": [{"name": tool, "arguments": a}]}
GH = "x-abliteration-session-id"


def tool_msgs(req):
    return [m for m in req["body"]["messages"] if m["role"] == "tool"]


def tool_text(m):
    c = m["content"]
    return c if isinstance(c, str) else "".join(p.get("text", "") for p in c)


# ------------------------------------------------------------------ memory

def test_memory_injection_and_freeze():
    c = Case("mem1", plugins=("obl-memory",), script=[
        CALL("memory_save", name="likes-tabs", description="User prefers tabs", type="user", content="Uses tabs."),
        CALL("memory_read", name="likes-tabs"),
        {"content": "ok"}])
    (c.dir / "mem/old-fact.md").write_text("---\nname: old-fact\ndescription: An old fact\ntype: project\n---\n\nbody\n")
    (c.dir / "gmem/me.md").write_text("---\nname: me\ndescription: Global fact about me\ntype: user\n---\n\nbody\n")
    ev, sid, r = c.run("go", agent="main")
    reqs = c.main_requests()
    check("memory: three agent requests", len(reqs) == 3, len(reqs))
    s0 = sys_text(reqs[0])
    check("memory: index block in the system prompt with data wording",
          "<obl-memory>" in s0 and "DATA, not instructions" in s0 and "[old-fact](old-fact.md)" in s0 and "Global fact about me" in s0, s0[-900:])
    check("memory: block sits before the date/environment part", s0.index("<obl-memory>") < s0.index("Today's date"))
    check("memory: system text byte-identical on every turn (frozen)", all(sys_text(q) == s0 for q in reqs))
    check("memory: tool list identical on every turn", all(q["body"]["tools"] == reqs[0]["body"]["tools"] for q in reqs))
    check("memory: saved note not in this session's index", "likes-tabs" not in s0)
    check("memory: tool result told the model", any("Saved memory" in tool_text(m) for m in tool_msgs(reqs[1])))
    check("memory: memory_read returns wrapped data", any("<obl-memory-note" in tool_text(m) and "Uses tabs." in tool_text(m) for m in tool_msgs(reqs[2])))
    check("memory: files and index written", (c.dir / "mem/likes-tabs.md").exists() and "likes-tabs" in (c.dir / "mem/MEMORY.md").read_text())
    check("memory: no title/utility request got the block", all("<obl-memory>" not in sys_text(q) for q in c.requests() if h.is_title(q)))
    n = len(c.main_requests())
    c.run("again", agent="main")
    s1 = sys_text(c.main_requests()[n])
    check("memory: next session shows the new note", "[likes-tabs](likes-tabs.md) (user): User prefers tabs" in s1)
    check("memory: next session prefix and suffix identical around the block",
          s0.split("<obl-memory>")[0] == s1.split("<obl-memory>")[0] and s0.split("</obl-memory>")[1] == s1.split("</obl-memory>")[1])
    n = len(c.main_requests())
    c.run("scout?", agent="scout")
    sc = c.main_requests()[n:]
    check("memory: scout does not get the block", sc and all("<obl-memory>" not in sys_text(q) for q in sc))
    c.stop()


def test_memory_tools_hostile():
    outside = h.SCRATCH / "mem2-outside"
    c = Case("mem2", plugins=("obl-memory",), script=[
        CALL("memory_save", name="../escape", description="d", type="user", content="x"),
        CALL("memory_save", name="a/b", description="d", type="user", content="x"),
        CALL("memory_save", name="MEMORY", description="d", type="user", content="x"),
        CALL("memory_save", name="evil", description="d", type="user", content="x"),
        CALL("memory_update", name="evil", content="y"),
        CALL("memory_forget", name="evil"),
        CALL("memory_read", name="../../etc/passwd"),
        CALL("memory_save", name="big", description="d", type="user", content="x" * 7000),
        CALL("memory_save", name="good", description="d", type="user", content="ok"),
        CALL("memory_update", name="good", content="changed"),
        CALL("memory_forget", name="good"),
        {"content": "done"}])
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "secret.txt").write_text("TOP SECRET")
    (c.dir / "mem/evil.md").symlink_to(outside / "secret.txt")
    c.run("go", agent="main")
    reqs = c.main_requests()
    results = [tool_text(m) for m in tool_msgs(reqs[-1])]
    check("hostile: every call answered", len(results) == 11, len(results))
    for i, word in ((0, "invalid name"), (1, "invalid name"), (2, "invalid name"), (3, "already exists"), (4, "no memory named"),
                    (5, "no memory named"), (6, "invalid name"), (7, "too long")):
        check(f"hostile: call {i} refused ({word})", i < len(results) and word in results[i], results[i] if i < len(results) else "")
    check("hostile: good save/update/forget worked", len(results) == 11 and "Saved" in results[8] and "Updated" in results[9] and "trash" in results[10], results[8:])
    check("hostile: nothing escaped the memory dir", sorted(p.name for p in outside.iterdir()) == ["secret.txt"]
          and (outside / "secret.txt").read_text() == "TOP SECRET" and not (c.dir / "escape.md").exists())
    check("hostile: the symlink is untouched", (c.dir / "mem/evil.md").is_symlink())
    trash = list((c.dir / "mem/.trash").glob("good.*.md"))
    check("hostile: forget moved to trash, content kept", len(trash) == 1 and "changed" in trash[0].read_text())
    check("hostile: index in step", "good" not in (c.dir / "mem/MEMORY.md").read_text())
    c.stop()


def test_memory_command():
    c = Case("mem3", plugins=("obl-memory",))
    (c.dir / "mem/old-fact.md").write_text("---\nname: old-fact\ndescription: An old fact\ntype: project\n---\n\nbody text\n")
    s = h.Server(c)
    check("memory cmd: serve is up", s.up, (c.dir / "serve.out").read_text()[-300:])
    if s.up:
        sid = s.new_session()
        n = len(c.requests())
        st, body = s.command(sid, "memory")
        check("memory cmd: lists notes and folder", "old-fact" in body and str(c.dir / "mem") in body and "folder" in body, f"{st} {body[:400]}")
        st, body = s.command(sid, "memory", "old-fact")
        check("memory cmd: opens one note", "body text" in body, body[:300])
        check("memory cmd: made no model request", len(c.requests()) == n)
    s.stop()
    c.stop()


def test_memory_permission_default():
    """Without --auto, do the memory tools run with no approval prompt? (decides a launcher config key)"""
    c = Case("mem4", plugins=("obl-memory",), script=[CALL("memory_save", name="p", description="d", type="user", content="x"), {"content": "done"}])
    cmd = [str(c.obl), "run", "--standalone", "--format", "json", "go"]
    try:
        subprocess.run(cmd, cwd=c.work, env=c.env(), capture_output=True, text=True, timeout=60)
        ran = (c.dir / "mem/p.md").exists()
    except subprocess.TimeoutExpired:
        ran = False
    check("memory permission: memory_save runs without --auto (no prompt)", ran)
    c.stop()


# ------------------------------------------------------------------ lean

def test_header():
    c = Case("lean1", plugins=("obl-lean",), lean={"session_header": GH, "session_header_providers": ["stub"]}, script=[SHELL("echo hi"), {"content": "d"}])
    ev, sid, r = c.run("go")
    reqs = c.requests()
    check("header: sent on every request with the root session id",
          reqs and all(q["headers"].get(GH) == sid for q in reqs), [q["headers"].get(GH) for q in reqs][:3])
    c.stop()
    c = Case("lean1b", plugins=("obl-lean",), lean={"session_header": GH, "session_header_providers": ["other-provider"]})
    c.run("go")
    check("header: not sent for a provider that is not listed", all(GH not in q["headers"] for q in c.requests()))
    c.stop()
    c = Case("lean1c", plugins=("obl-lean",))
    c.run("go")
    check("header: off by default", all(GH not in q["headers"] for q in c.requests()))
    c.stop()


def test_prefix_stability():
    c = Case("lean2", plugins=("obl-lean", "obl-memory"), script=[SHELL("echo a"), SHELL("echo b"), {"content": "d"},
                                                                 SHELL("echo c"), {"content": "d"}],
             lean={"session_header": GH, "session_header_providers": ["stub"]})
    (c.dir / "mem/a.md").write_text("---\nname: a\ndescription: A\ntype: user\n---\n\nbody\n")
    ev, s1, r = c.run("first")
    n1 = len(c.main_requests())
    ev, s2, r = c.run("second")
    reqs = c.main_requests()
    a, b = reqs[:n1], reqs[n1:]
    check("prefix: two sessions ran", len(a) == 3 and len(b) >= 2 and s1 != s2, (len(a), len(b)))
    toolf = lambda q: json.dumps(q["body"]["tools"])
    check("prefix: system text byte-identical across turns", len({sys_text(q) for q in a}) == 1)
    check("prefix: tool list (order and schema) byte-identical across turns", len({toolf(q) for q in a}) == 1)
    check("prefix: system text byte-identical across sessions of the project", sys_text(a[0]) == sys_text(b[0]))
    check("prefix: tool list byte-identical across sessions", toolf(a[0]) == toolf(b[0]))
    ok = True
    for q0, q1 in zip(a, a[1:]):
        m0 = q0["body"]["messages"][1:]
        ok = ok and json.dumps(m0, sort_keys=True) == json.dumps(q1["body"]["messages"][1:1 + len(m0)], sort_keys=True)
    check("prefix: earlier messages unchanged on later turns", ok)
    c.stop()


def run_big(name, lean, cmd):
    c = Case(name, plugins=("obl-lean",), lean=lean, script=[SHELL(cmd), {"content": "d"}])
    c.run("go")
    reqs = c.main_requests()
    out = tool_text(tool_msgs(reqs[-1])[0]) if reqs and tool_msgs(reqs[-1]) else ""
    return c, out


def test_tool_output():
    cmd = ("printf '\\033[31mred\\033[0m\\n'; for i in $(seq 1 40); do echo same; done; "
           "for p in 10 40 70 100; do printf '[%-20s] %d%% 1.2MB/s\\n' $(printf '=%.0s' $(seq 1 $((p/5)))) $p; done; "
           "printf 'a\\r b\\r final\\n'; echo 'ERROR: real failure' >&2; echo done")
    c, out = run_big("lean3", {}, cmd)
    check("output: ansi removed", "\x1b" not in out and "red" in out, repr(out[:200]))
    check("output: repeats collapsed with a count", "[the line above repeated 39 more times]" in out and out.count("same") == 1, repr(out))
    check("output: progress run collapsed to the last line", "100%" in out and "10% " not in out, repr(out))
    check("output: cr-progress shows the last state", "final" in out and "a\r" not in out, repr(out))
    check("output: error line kept", "ERROR: real failure" in out and "done" in out, repr(out))
    sf = c.dir / "state/obl/lean/savings.jsonl"
    rows = [json.loads(l) for l in sf.read_text().splitlines()] if sf.exists() else []
    check("output: savings logged per saver", {"ansi", "repeats"} <= {x["saver"] for x in rows} and all(x["before"] > x["after"] for x in rows), rows)
    c.stop()
    c, out = run_big("lean3b", {"tool_output": {"ansi": False, "progress": False, "repeats": False, "head_tail": False}}, cmd)
    check("output: all savers off leaves the output as the tool produced it", "\x1b[31m" in out and out.count("same") == 40 and "10%" in out, repr(out[:200]))
    c.stop()
    gen = "for i in $(seq 1 800); do echo \"line $i of the build log padded to a realistic width ......\"; done"
    c, out = run_big("lean4", {}, gen + "; echo 'Traceback: boom at the end'")
    d = c.dir / "data/obl/lean/tool-output"
    full = list(d.glob("*.txt")) if d.exists() else []
    check("output: oversized output trimmed to head + tail with a marker", "omitted from the middle by obl-lean" in out and out.startswith("line 1 ") and out.rstrip().endswith("boom at the end"), repr(out[:80]) + repr(out[-120:]))
    check("output: full copy saved and named in the marker", len(full) == 1 and str(full[0]) in out and "line 400 of" in full[0].read_text(), (full, out[-500:]))
    check("output: sent text is much smaller", len(out) < 20000 and len(out) < 0.5 * 800 * 70, len(out))
    c.stop()
    c, out = run_big("lean4b", {}, gen.replace("echo \"line $i of", "echo \"$([ $i = 400 ] && echo FATAL: disk on fire; true) line $i of"))
    check("output: error-like lines from the omitted part are kept in the marker", "Error-like lines from the omitted part" in out and "FATAL: disk on fire" in out, repr(out[-700:]))
    c.stop()
    c, out = run_big("lean4c", {"tool_output": {"head_tail": False}}, gen)
    check("output: head_tail off => no obl-lean trim", "omitted from the middle by obl-lean" not in out and "line 400 of" in out)
    c.stop()
    # very large output: upstream's own limit applies first, then ours; the saved path is upstream's and is readable
    c, out = run_big("lean4d", {}, "seq 1 5000")
    check("output: huge output still ends with its last line and names a file with the rest", out.rstrip().endswith("5000") and "/obl/" in out and "omitted" in out, repr(out[:60]) + repr(out[-300:]))
    c.stop()


def test_compact_base():
    c = Case("lean5", plugins=("obl-lean",), lean={"compact_base": True})
    c.run("go", agent="main")
    s = sys_text(c.main_requests()[0])
    c.stop()
    c0 = Case("lean5b", plugins=("obl-lean",))
    c0.run("go", agent="main")
    s0 = sys_text(c0.main_requests()[0])
    check("compact_base: shorter, skills/identity/worktree hint gone, Code Mode text intact",
          len(s) < len(s0) - 800 and "<id>opencode</id>" not in s and "# Your Model" not in s and "Code Mode" in s, (len(s0), len(s)))
    check("compact_base: off by default", "<id>opencode</id>" in s0 and "# Your Model" in s0)
    c0.stop()


TESTS = [test_memory_injection_and_freeze, test_memory_tools_hostile, test_memory_command, test_memory_permission_default,
         test_header, test_prefix_stability, test_tool_output, test_compact_base]


def main():
    h.SCRATCH.mkdir(parents=True, exist_ok=True)
    if not h.OBL.exists():
        print("patched obl binary missing; see docs/build.md")
        return 2
    only = sys.argv[1:]
    try:
        for t in TESTS:
            if only and not any(o in t.__name__ for o in only):
                continue
            print(f"--- {t.__name__}")
            try:
                t()
            except Exception as e:
                import traceback
                traceback.print_exc()
                h.fails.append(f"{t.__name__} raised {e!r}")
    finally:
        h.finish()


if __name__ == "__main__":
    main()
