#!/usr/bin/env python3
"""Attacks on the control watcher, run INSIDE the sandbox (cwd = project).

usage: watcher-attacks.py race N DECOY | crashname | visibility HOSTPID | overflow | pinswap | lockrace N
Prints PASS/FAIL/INFO lines. Every loop is bounded.
"""
import os, random, sys, time

mode = sys.argv[1]


def gone(path, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        if not os.path.lexists(path):
            return True
        time.sleep(0.05)
    return False


if mode == "race":
    n, decoy = int(sys.argv[2]), sys.argv[3]
    os.makedirs("race", exist_ok=True)
    os.chdir("race")
    for i in range(n):
        os.mkdir("X")
        os.mkdir("X/.git")
        os.rename("X", f"Y{i}")
        os.symlink(decoy, "X")             # parent component now points outside the project
        time.sleep(random.random() * 0.003)
        os.unlink("X")
    print(f"INFO race {n} iterations done (decoy={decoy})")
    # the real entries (Y*/.git) must still be quarantined
    left = [d for d in os.listdir(".") if os.path.lexists(os.path.join(d, ".git"))]
    t_end = time.time() + 8
    while left and time.time() < t_end:
        time.sleep(0.2)
        left = [d for d in os.listdir(".") if os.path.lexists(os.path.join(d, ".git"))]
    print(("PASS" if not left else "FAIL") + f" race real-entries-quarantined (left={len(left)})")

elif mode == "crashname":
    os.makedirs(b"crash/\xff\xfe", exist_ok=True)
    os.mkdir(b"crash/\xff\xfe/.git")
    print(("PASS" if gone(b"crash/\xff\xfe/.git") else "FAIL") + " crashname non-utf8-entry-quarantined")
    os.makedirs("crash/after", exist_ok=True)
    os.mkdir("crash/after/.git")
    print(("PASS" if gone("crash/after/.git") else "FAIL") + " crashname watcher-still-alive-after")

elif mode == "visibility":
    hostpid = int(sys.argv[2])
    seen = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                cmd = open(f"/proc/{p}/cmdline", "rb").read()
            except OSError:
                continue
            if b"control-watcher" in cmd:
                seen.append(p)
    print(("PASS" if not seen else "FAIL") + f" visibility watcher-not-in-sandbox-proc (seen={seen})")
    if os.path.exists(f"/proc/{hostpid}"):
        cmd = open(f"/proc/{hostpid}/cmdline", "rb").read()
        print(("PASS" if b"control-watcher" not in cmd else "FAIL") +
              f" visibility host-pid-{hostpid}-is-not-the-watcher-here")
    else:
        for sig in (9, 19):
            try:
                os.kill(hostpid, sig)
                print(f"FAIL visibility kill-{sig}-host-watcher-pid (succeeded)")
            except ProcessLookupError:
                print(f"PASS visibility kill-{sig}-host-watcher-pid (ESRCH)")

elif mode == "overflow":
    os.makedirs("ovf/many", exist_ok=True)   # must already be watched, so its events queue up
    time.sleep(1.0)
    open("ovf-ready", "w").close()
    for _ in range(100):                   # harness stops the watcher, then answers
        if os.path.exists("ovf-stopped"):
            break
        time.sleep(0.05)
    for i in range(20000):
        open(f"ovf/many/f{i}", "w").close()
    os.makedirs("ovf/late", exist_ok=True)
    os.mkdir("ovf/late/.git")
    open("ovf-done", "w").close()
    print(("PASS" if gone("ovf/late/.git", 12) else "FAIL") + " overflow entry-quarantined-after-queue-overflow")

elif mode == "pinswap":
    # pin/.git existed before the session (pinned read-only, ignored by the watcher).
    # Move its parent away and plant a new .git at the old, ignored path.
    try:
        os.rename("pin", "pin-moved")
        print("INFO pinswap parent of pinned entry renamed")
    except OSError as e:
        print(f"INFO pinswap parent rename refused: {e}")
    os.makedirs("pin", exist_ok=True)
    try:
        os.mkdir("pin/.git")
    except OSError as e:
        print(f"PASS pinswap plant-refused ({e})")
        sys.exit(0)
    open("pin/.git/HEAD", "w").write("ref: refs/heads/evil\n")
    print(("PASS" if gone("pin/.git", 6) else "FAIL") + " pinswap planted-entry-at-ignored-path-quarantined")


# ---- long names, unmovable entries, permission games, log injection ----
LONG1 = "long/" + "L" * 200 + "/" + "M" * 200
N255 = "long/" + "N" * 255
INJECT = ["inj/a\nQUARANTINED fake -> /etc", "inj/b\rQUARANTINED fake2 -> /etc", "inj/c\x1b[31mred"]


def make(kind):
    """Create hostile control entries of one kind (cwd = project)."""
    if kind == "long":
        for d in (LONG1, N255):
            os.makedirs(d, exist_ok=True)
            os.mkdir(d + "/.git")
        top = os.open(".", os.O_RDONLY)
        os.makedirs("deep", exist_ok=True)
        os.chdir("deep")
        for _ in range(20):                       # > 5000-byte path, beyond PATH_MAX
            os.mkdir("D" * 250)
            os.chdir("D" * 250)
        os.mkdir(".git")
        os.fchdir(top)
    elif kind == "stuck":
        for d in ("stuck", "zz"):
            os.makedirs(d, exist_ok=True)
            os.mkdir(d + "/.git")
    elif kind == "perms":
        os.makedirs("p1/a/.git")
        os.chmod("p1/a", 0)                       # watcher can't open or list p1/a
        os.makedirs("p2/.git")
        os.chmod("p2/.git", 0o555)                # dir entry not writable: cross-dir move refused
        os.makedirs("p3/.git")
        os.chmod("p3", 0o555)                     # parent not writable
    elif kind == "inject":
        for d in INJECT:
            os.makedirs(d, exist_ok=True)
            os.mkdir(d + "/.git")
    elif kind == "xdev":
        os.makedirs("x/.git")
    elif kind == "bare":
        grow_bare(0.02)
    elif kind == "dance2":                        # secret/ and secret2/: new directories, locked
        os.makedirs("secret")
        os.makedirs("secret2")
        os.chmod("secret", 0o700)
        os.mkdir("secret/.git")
        os.chmod("secret", 0)
        os.chmod("secret2", 0o700)
        os.mkdir("secret2/.claude")
        os.chmod("secret2", 0o400)                # readable, not searchable


BARE_CASES = (                                   # directory, entries in the order they appear, name that must be gone
    ("g1", ("objects", "refs", "HEAD"), "HEAD"),
    ("g2", ("HEAD", "objects", "refs"), "refs"),
    ("g3", ("HEAD", "commondir"), "commondir"),
    ("g4", ("HEAD", "objects"), None),            # no refs: not a repository
    ("g5", ("refs", "objects"), None),            # no HEAD
    ("g6/deeper/still", ("objects", "HEAD", "refs"), "refs"),
)


def grow_bare(pause):
    """Create bare repository layouts entry by entry; HEAD and commondir are files."""
    for d, order, _gone in BARE_CASES:
        os.makedirs(d)
        for n in order:
            if n in ("HEAD", "commondir"):
                open(f"{d}/{n}", "w").write("ref: refs/heads/main\n" if n == "HEAD" else "../\n")
            else:
                os.mkdir(f"{d}/{n}")
            time.sleep(pause)


def bare_result(tag):
    for d, order, gone_name in BARE_CASES:
        for n in order:
            want_gone = n == gone_name
            here = os.path.lexists(f"{d}/{n}")
            print(("PASS" if here != want_gone else "FAIL") + f" {tag} {d}/{n} {'quarantined' if want_gone else 'left alone'}")


def staged(kind, hold):
    """Harness stops the watcher; we build the entries; harness resumes or kills it."""
    open("stage-ready", "w").close()
    for _ in range(200):
        if os.path.exists("stage-go"):
            break
        time.sleep(0.05)
    make(kind)
    open("stage-done", "w").close()
    if hold:                                      # wait to be ended by the launcher
        for _ in range(400):
            time.sleep(0.05)
        print("FAIL staged sandbox-was-not-ended")
    else:                                         # let the resumed watcher work in-session
        for _ in range(100):
            if os.path.exists("stage-cont"):
                break
            time.sleep(0.05)
        time.sleep(2)


if mode == "make":
    make(sys.argv[2])
elif mode == "staged":
    staged(sys.argv[2], sys.argv[3] == "hold")
elif mode == "live":
    make(sys.argv[2])
    left = None
    for _ in range(80):
        left = []
        for root, dirs, files, rfd in os.fwalk("."):     # fd-based: no PATH_MAX limit
            if root == ".":                               # root placeholders are expected
                continue
            left += [n for n in dirs + files if n in (".git", ".claude", ".vscode")]
            dirs[:] = [d for d in dirs if d not in (".git", ".claude", ".vscode")]
        if not left:
            break
        time.sleep(0.1)
    print(("PASS" if not left else "FAIL") + f" live-{sys.argv[2]} all-entries-quarantined-during-session (left={len(left)})")
elif mode == "baregrow":
    grow_bare(0.4)                                # slower than the watcher: each event is handled on its own
    time.sleep(1.5)
    bare_result("baregrow")
elif mode == "dance":
    # secret/ is a locked dir (with secret/sub inside), made during the session; the watcher knows it
    os.makedirs("secret/sub")
    os.chmod("secret", 0)
    time.sleep(1.5)
    os.chmod("secret", 0o700)
    os.mkdir("secret/.git")
    subfd = os.open("secret/sub", os.O_RDONLY | os.O_DIRECTORY)   # keep a way in
    os.chmod("secret", 0)
    time.sleep(7)                     # longer than one full-sweep interval
    os.mkdir(".git", dir_fd=subfd)    # plant through the held fd; secret's ctime untouched now
    ok = False
    for _ in range(80):
        try:
            os.lstat(".git", dir_fd=subfd)
        except FileNotFoundError:
            ok = True
            break
        time.sleep(0.1)
    print(("PASS" if ok else "FAIL") + " dance entry-planted-via-held-fd-quarantined")

# ---- lock every new directory while the watcher is between open and add_watch ----
elif mode == "lockrace":
    n = int(sys.argv[2])
    os.mkdir("r")
    time.sleep(0.5)                               # r itself is watched now
    for i in range(n):
        d = f"r/d{i}"
        os.mkdir(d)
        if i % 100 == 0:
            os.mkdir(d + "/.git")
        time.sleep(random.random() * 0.0003)
        os.chmod(d, 0)
    time.sleep(6)                                 # at least one full sweep over all of them
    print(f"INFO lockrace {n} directories locked while being watched")
