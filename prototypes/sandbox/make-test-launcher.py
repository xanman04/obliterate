#!/usr/bin/env python3
"""Test helper: make-test-launcher.py DEST_DIR

Writes a copy of obl-sandbox-run into DEST_DIR (and links control-watcher.py next to it) with three
test-only switches added that the shipped launcher doesn't have, and prints the copy's path:
  --no-watch          no watcher and no quarantine (tests that look at the mounts alone)
  OBL_WATCH_STALE     heartbeat limit in seconds (the shipped one is fixed at 10)
  OBL_PARENT_GRACE    seconds the launcher waits after its own parent died (shipped: fixed at 8)
It stops with an error if the launcher no longer has the lines it patches, so a copy can't silently
differ from what a test expects."""
import os, sys

HERE = os.path.dirname(os.path.realpath(__file__))
dest = sys.argv[1]
src = open(os.path.join(HERE, "obl-sandbox-run")).read()
for old, new in (
    ("    --) shift; break ;;\n", "    --no-watch) watch=0; shift ;;\n    --) shift; break ;;\n"),
    ("stale=10 ", "stale=${OBL_WATCH_STALE:-10} "),
    ("gone=0 grace=8\n", "gone=0 grace=${OBL_PARENT_GRACE:-8}\n"),
):
    if src.count(old) != 1:
        sys.exit(f"make-test-launcher: expected exactly one {old!r} in obl-sandbox-run")
    src = src.replace(old, new)
os.makedirs(dest, exist_ok=True)
out = os.path.join(dest, "obl-sandbox-run")
with open(out, "w") as f:
    f.write(src)
os.chmod(out, 0o755)
link = os.path.join(dest, "control-watcher.py")
if not os.path.lexists(link):
    os.symlink(os.path.join(HERE, "control-watcher.py"), link)
print(out)
