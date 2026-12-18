#!/usr/bin/env python3
"""Host-side check: list control-named entries left in a tree (fd-based walk, no PATH_MAX
limit). Unreadable directories count as failures, so they can't hide entries."""
import os, sys
CONTROL = {".git", ".obl", ".opencode", ".agents", ".claude", ".codex", ".vscode", ".idea",
           ".zed", ".cursor", ".devcontainer", ".husky", ".envrc", ".mcp.json"}
skip = set(sys.argv[2:])
bad = []
def err(e):
    bad.append(f"UNREADABLE {e}")
for root, dirs, files, rfd in os.fwalk(sys.argv[1], onerror=err):
    for n in dirs + files:
        if n in CONTROL and os.path.join(root, n) not in skip:
            bad.append(repr(os.path.join(root, n)[:120]))
    dirs[:] = [d for d in dirs if d not in CONTROL]
print(len(bad))
for b in bad[:5]:
    print(b, file=sys.stderr)
