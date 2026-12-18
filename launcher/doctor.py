"""`obl doctor`: is everything in place? Read-only, except that nothing is ever printed about a key beyond yes/no."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import VERSION, common, keys, session, settings
from .common import APP_ROOT, NAME, SANDBOX_DIR, Paths, UserError, visible


def _read(p, default=""):
    try:
        return Path(p).read_text().strip()
    except OSError:
        return default


def run(paths: Paths) -> int:
    bad = 0

    def line(ok, what, detail=""):
        nonlocal bad
        bad += ok is False
        print(f"  {'ok  ' if ok else 'note' if ok is None else 'FAIL'}  {what}{': ' + detail if detail else ''}")

    print(f"{NAME} {VERSION} at {APP_ROOT}")
    for tool, why in (("bwrap", "bubblewrap, the sandbox"), ("socat", "the model bridge's inner end"), ("setpriv", "stops helpers with the launcher"),
                      ("git", "agent commits"), ("python3", "launcher and brokers")):
        p = shutil.which(tool, path="/usr/bin:/bin")
        line(bool(p), f"{tool} ({why})", p or "not installed")
    line(sys.version_info >= (3, 11), "Python 3.11 or newer", ".".join(map(str, sys.version_info[:3])))
    try:
        r = subprocess.run(["/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--ro-bind", "/", "/", "--proc", "/proc",
                            "/usr/bin/true"], capture_output=True, text=True, timeout=10, env={}, cwd="/")
        line(r.returncode == 0, "unprivileged user namespaces (a sandbox can be created)", "" if r.returncode == 0 else r.stderr.strip()[:200])
    except (OSError, subprocess.TimeoutExpired) as e:
        line(False, "unprivileged user namespaces", type(e).__name__)
    y = _read("/proc/sys/kernel/yama/ptrace_scope")
    line(y.isdigit() and int(y) >= 1, "kernel.yama.ptrace_scope is 1 or higher", y or "missing")
    t = _read("/proc/sys/dev/tty/legacy_tiocsti")
    line(True if t == "0" else None, "terminal input injection is off in the kernel", "" if t == "0" else "not off; the sandbox gets its own terminal anyway")
    w, i = _read("/proc/sys/fs/inotify/max_user_watches"), _read("/proc/sys/fs/inotify/max_user_instances")
    line(int(w or 0) >= 100_000 or None, "inotify limits (one watch per folder in the project)", f"{w} watches, {i} instances")

    try:
        e = session.engine_path()
        line(True, "engine", f"{e} ({e.stat().st_size >> 20} MB)")
    except UserError as ex:
        line(False, "engine", str(ex))
    for p in (session.RUNNER, SANDBOX_DIR / "control-watcher.py", SANDBOX_DIR / "broker-git.py", SANDBOX_DIR / "approval/approval-service.py"):
        if not os.access(p, os.R_OK):
            line(False, "launcher file", f"{p} is missing")

    s = None
    try:
        roles = json.loads((APP_ROOT / "config/roles.json").read_text())
        s = settings.load(paths, list(roles["roles"]))
        line(True, "settings", f"{paths.settings if paths.settings.exists() else 'defaults'}; provider profile {s.profile_name}, "
                               f"limits ${s.limits['session']:.2f} per session, ${s.limits['day']:.2f} per day")
    except UserError as ex:
        line(False, "settings", str(ex))
    project = None
    try:
        project = common.find_project()
        common.check_project(project, paths)
        line(True, "current project", f"{visible(str(project.root))} ({'git' if project.git else 'plain folder'})")
    except UserError as ex:
        line(None, "current folder", str(ex))
    if s:
        try:
            k = keys.resolve(paths, project, s)
            line(True if k else False, "API key", {"project": "yes, this project's own", "default": "yes, the default one", "env": f"yes, from ${k.detail}"}[k.source]
                 if k else keys.missing_message(s))
        except UserError as ex:
            line(False, "API key", str(ex))

    live = 0
    for d, info, alive in session.sessions(paths):
        if alive:
            live += 1
            line(True, "running session", f"{d.name} in {visible(str(info.get('root')))} since {time.strftime('%H:%M', time.localtime(info.get('started', 0)))}")
        else:
            line(None, "leftover of a killed session", f"{d} (removed at the next start)")
    # Two folders the sandbox runner keeps state in: entries it moved out of projects, and folder modes it still has to put back.
    q = paths.state / "quarantine"
    if q.is_dir():
        for pj in sorted(x for x in q.iterdir() if x.is_dir()):
            if pj.name != ".obl-restore":
                n = sum(1 for x in pj.iterdir() if x.name.startswith("q-"))
                if n:
                    line(None, "quarantined entries", f"{n} in {pj} (moved out of the project, never deleted; .log there says where from)")
        journals = [j for r in [q, *(x for x in q.iterdir() if x.is_dir())] for j in (r / ".obl-restore").glob("*.journal")] if live == 0 else []
        line(None if journals else True, "folder permissions changed by the watcher",
             f"{len(journals)} journal(s) to restore; done at the next start in that project" if journals else "nothing left to restore" if live == 0 else "not checked while a session runs")
    if project and not live:
        left = [n for n in session.PLACEHOLDERS if session.is_placeholder(project.root / n)]
        line(None if left else True, "empty protective folders in this project",
             f"{', '.join(left)} left by a killed session; safe to remove with rmdir" if left else "none")
    print("all good" if not bad else f"{bad} problem{'s' if bad > 1 else ''} to fix")
    return 1 if bad else 0
