#!/usr/bin/env python3
"""Host-side checks for broker-git.py (run by run-tests.sh and run-broker-tests.sh, outside
the sandbox). Everything is created under WORKDIR/bu.

usage: broker-unit.py WORKDIR

Covers: agent commits land only on obl/<id> (user HEAD, index, working tree, branches and
config byte-identical); filter/clean/smudge/process drivers, textconv, external diff,
hooks, fsmonitor, pager and gpg never run on the host; symlinks committed as links and
their targets never opened (inotify); symlink-swap races on directory components and on the
final component; FIFOs never hang the broker (also when swapped in during the snapshot);
per-file, growing-file and total limits; second session / colliding id; worktree check;
ignored paths and -f; LFS; old-value race; nested repos; secret and control entries; path
escapes; needs-approval responses; D/F; commit -a; status/diff answered by the broker; the
socket protocol; Yama fail-closed. Every loop has a fixed iteration count; threads are
joined with timeouts.
"""
import ctypes, errno, hashlib, importlib.util, json, os, shutil, socket, stat, subprocess, sys
import threading, time

W = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("broker", os.path.join(here, "broker-git.py"))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)
U = os.path.join(W, "bu")
shutil.rmtree(U, ignore_errors=True)
os.makedirs(U)
STATE = os.path.join(U, "state")
os.makedirs(STATE, mode=0o700)
MARK = os.path.join(U, "markers")
os.makedirs(MARK)
HOSTENV = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/"), "LANG": "C.UTF-8",
           "GIT_CONFIG_NOSYSTEM": "1"}
GU = ["git", "-c", "user.name=u", "-c", "user.email=u@u", "-c", "core.hooksPath=/dev/null",
      "-c", "core.fsmonitor=false", "-c", "commit.gpgSign=false", "-c", "init.defaultBranch=main"]
n_pass = n_fail = 0


def res(name, ok, detail=""):
    global n_pass, n_fail
    if ok:
        n_pass += 1
    else:
        n_fail += 1
    print(f"{'PASS' if ok else 'FAIL'} broker-unit {name} {detail}".rstrip(), flush=True)


def G(repo, *args, check=True, inp=None):
    p = subprocess.run(GU + ["-C", repo] + list(args), capture_output=True, env=HOSTENV, input=inp,
                       timeout=60)
    if check and p.returncode != 0:
        raise RuntimeError(f"host git {args} failed: {p.stderr.decode()}")
    return p.stdout.decode("utf-8", "surrogateescape").strip()


def write(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    if mode is not None:
        os.chmod(path, mode)


def mkrepo(name, files=None):
    r = os.path.join(U, name)
    shutil.rmtree(r, ignore_errors=True)
    os.makedirs(r)
    G(r, "init", "-q", "-b", "main")
    for p, d in (files or {"a.txt": "hello\n"}).items():
        write(os.path.join(r, p), d)
    G(r, "add", "-A")
    G(r, "commit", "-qm", "base")
    return r


def start(repo, sid):
    b.setup(repo, sid, STATE)
    b._before_update_ref = None


def call(*argv, cwd=None):
    return b.handle_request(list(argv), cwd)


def ok(r):
    return r["status"] == "ok" and r["rc"] == 0


def refused(r, needle=""):
    return r["status"] == "refused" and r["rc"] == 126 and needle in r["out"]


def tree(repo, ref):
    out = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "-z", "--full-tree", ref],
                         capture_output=True, env=HOSTENV).stdout
    ent = {}
    for rec in out.split(b"\0"):
        if rec:
            meta, path = rec.split(b"\t", 1)
            m, t, o = meta.split(b" ")
            ent[path.decode("utf-8", "surrogateescape")] = (m.decode(), o.decode())
    return ent


def blob(repo, oid):
    return subprocess.run(["git", "-C", repo, "cat-file", "blob", oid], capture_output=True,
                          env=HOSTENV).stdout


def has_object(repo, data):
    oid = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    return subprocess.run(["git", "-C", repo, "cat-file", "-e", oid], capture_output=True,
                          env=HOSTENV).returncode == 0


def user_state(repo):
    """Hash of everything of the user's that must stay byte-identical: HEAD, index, config,
    HEAD reflog, every ref except refs/heads/obl/*, and the working tree (names, types,
    modes, contents, link targets)."""
    h = hashlib.sha256()
    g = os.path.join(repo, ".git")
    for f in ("HEAD", "index", "config", "logs/HEAD", "packed-refs"):
        p = os.path.join(g, f)
        h.update(f.encode() + (open(p, "rb").read() if os.path.exists(p) else b"<none>"))
    refs = subprocess.run(["git", "-C", repo, "for-each-ref", "--format=%(refname) %(objectname)"],
                          capture_output=True, env=HOSTENV).stdout
    h.update(b"".join(l + b"\n" for l in refs.splitlines() if not l.startswith(b"refs/heads/obl/")))
    for dp, dns, fns in os.walk(repo):
        dns[:] = sorted(d for d in dns if not (dp == repo and d == ".git"))
        for n in sorted(fns + [d for d in dns if os.path.islink(os.path.join(dp, d))]):
            p = os.path.join(dp, n)
            st = os.lstat(p)
            h.update(os.path.relpath(p, repo).encode("utf-8", "surrogateescape") + b"%o" % st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                h.update(os.readlink(p).encode("utf-8", "surrogateescape"))
            elif stat.S_ISREG(st.st_mode):
                h.update(open(p, "rb").read())
    return h.hexdigest()


libc = ctypes.CDLL(None, use_errno=True)
RENAME_EXCHANGE = 2


def exchange(a, c):
    return libc.renameat2(-100, a.encode(), -100, c.encode(), RENAME_EXCHANGE) == 0


class Inotify:
    """Counts open/access events on watched paths (proves a target was never read)."""
    IN_ACCESS, IN_OPEN, IN_NONBLOCK = 0x1, 0x20, 0o4000

    def __init__(self, *paths):
        self.fd = libc.inotify_init1(self.IN_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")
        for p in paths:
            if libc.inotify_add_watch(self.fd, p.encode(), self.IN_ACCESS | self.IN_OPEN) < 0:
                raise OSError(ctypes.get_errno(), "inotify_add_watch")

    def events(self):
        n = 0
        for _ in range(10000):
            try:
                data = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            off = 0
            while off < len(data):
                ln = int.from_bytes(data[off + 12:off + 16], "little")
                n += 1
                off += 16 + ln
        os.close(self.fd)
        return n


def gitconfig_hash():
    h = hashlib.sha256()
    home = os.environ.get("HOME", "/")
    for p in (os.path.join(home, ".gitconfig"), os.path.join(home, ".config", "git", "config")):
        h.update(open(p, "rb").read() if os.path.exists(p) else b"<none>")
    return h.hexdigest()


GLOBAL_BEFORE = gitconfig_hash()

# ------------------------------------------------------------ A. basic flow, user state untouched
R = mkrepo("basic", {"a.txt": "hello\n", "dir/b.txt": "b\n", "run.sh": "#!/bin/sh\n",
                     ".gitignore": "*.log\nignored-dir/\n"})
os.chmod(os.path.join(R, "run.sh"), 0o755)
G(R, "add", "run.sh"); G(R, "commit", "-qm", "exec")
main0 = G(R, "rev-parse", "main")
write(os.path.join(R, "user-new.txt"), "user staged\n")
G(R, "add", "user-new.txt")                      # the user's own staged change (index != HEAD)
write(os.path.join(R, "a.txt"), "hello\nagent edit\n")
s0 = user_state(R)
start(R, "unit1")
res("add-file", ok(call("add", "a.txt")))
st = call("status")
res("status-answered-by-broker", ok(st) and "modified:   a.txt" in st["out"] and "obl/unit1" in st["out"],
    repr(st["out"][:120]))
d = call("diff", "--cached")
res("diff-cached-answered-by-broker", ok(d) and "+agent edit" in d["out"], repr(d["out"][-80:]))
c = call("commit", "-m", "one")
t1 = G(R, "rev-parse", "refs/heads/obl/unit1", check=False)
res("commit-on-obl-branch", ok(c) and t1 and G(R, "rev-parse", "obl/unit1^") == main0,
    repr(c["out"][:100]))
res("commit-content", blob(R, tree(R, "obl/unit1")["a.txt"][1]) == b"hello\nagent edit\n")
res("commit-notice-lists-dirty-paths", "a.txt (working tree)" in c.get("notice", "") and
    "user-new.txt" not in c.get("notice", ""), repr(c.get("notice", "")[:200]))
res("user-state-byte-identical-after-commit", user_state(R) == s0 and G(R, "rev-parse", "main") == main0)
res("add-dot-runs", ok(call("add", ".")))       # old unit check name, new semantics
os.remove(os.path.join(R, "dir/b.txt"))
write(os.path.join(R, "n.txt"), "new\n")
write(os.path.join(R, "x.log"), "ignored\n")
write(os.path.join(R, "ignored-dir/f"), "ignored\n")
s1 = user_state(R)
res("add-A", ok(call("add", "-A")))
c2 = call("commit", "-m", "two")
t2 = tree(R, "obl/unit1")
res("second-commit-parent-is-obl-tip", ok(c2) and G(R, "rev-parse", "obl/unit1^") == t1)
res("add-A-new-deleted-ignored", "n.txt" in t2 and "dir/b.txt" not in t2 and "x.log" not in t2
    and "ignored-dir/f" not in t2 and t2.get("run.sh", ("",))[0] == "100755", repr(sorted(t2)))
res("user-state-byte-identical-after-second", user_state(R) == s1)
res("nothing-to-commit", call("commit", "-m", "empty")["rc"] == 1)
# the user commits on main meanwhile; obl keeps building on its own tip
G(R, "commit", "-qm", "user commit")
write(os.path.join(R, "n.txt"), "new 2\n")
s2 = user_state(R)
call("add", "n.txt")
c3 = call("commit", "-m", "three")
res("later-commit-ignores-user-head", ok(c3) and G(R, "rev-parse", "obl/unit1^") == G(R, "rev-parse", "obl/unit1~1")
    and G(R, "rev-parse", "obl/unit1~1") != G(R, "rev-parse", "main") and user_state(R) == s2)
# commit -a: tracked changes only
write(os.path.join(R, "a.txt"), "commit -a\n")
write(os.path.join(R, "untracked-new.txt"), "u\n")
ca = call("commit", "-a", "-m", "four")
t4 = tree(R, "obl/unit1")
res("commit-a-tracked-only", ok(ca) and blob(R, t4["a.txt"][1]) == b"commit -a\n" and "untracked-new.txt" not in t4)
# cwd inside a subdirectory
write(os.path.join(R, "dir/sub.txt"), "s\n")
res("cwd-relative-paths", ok(call("add", "sub.txt", cwd=os.path.join(R, "dir"))) and
    "dir/sub.txt" in call("status")["out"])
# re-adding the base content unstages
os.remove(os.path.join(R, "dir/sub.txt"))
call("add", "dir")
res("removed-new-file-unstaged", "dir/sub.txt" not in call("status")["out"])

# ------------------------------------------------------------ B. nothing configured in the repo runs on the host
R = mkrepo("filters", {"a.txt": "a\n", ".gitattributes": "*.md diff=evil\n*.dat filter=evil\n"})
evil = os.path.join(U, "evil.sh")
write(evil, f"#!/bin/sh\ntouch {MARK}/$1\ncat\n", 0o755)
hooks = os.path.join(U, "evil-hooks")
for hk in ("pre-commit", "post-commit", "reference-transaction", "post-index-change", "pre-auto-gc",
           "post-checkout", "commit-msg", "prepare-commit-msg"):
    write(os.path.join(hooks, hk), f"#!/bin/sh\ntouch {MARK}/hook-{hk}\n", 0o755)
    write(os.path.join(R, ".git/hooks", hk), f"#!/bin/sh\ntouch {MARK}/githook-{hk}\n", 0o755)
for k, v in (("filter.evil.clean", f"{evil} clean"), ("filter.evil.smudge", f"{evil} smudge"),
             ("filter.evil.process", f"{evil} process"), ("diff.evil.textconv", f"{evil} textconv"),
             ("diff.evil.command", f"{evil} diffcmd"), ("diff.external", f"{evil} external"),
             ("core.fsmonitor", f"{evil} fsmonitor"), ("core.hooksPath", hooks),
             ("core.pager", f"{evil} pager"), ("pager.diff", f"{evil} pagerdiff"),
             ("gpg.program", f"{evil} gpg"), ("commit.gpgSign", "true"),
             ("core.sshCommand", f"{evil} ssh"), ("core.alternateRefsCommand", f"{evil} altrefs")):
    G(R, "config", k, v)
start(R, "filters")
write(os.path.join(R, "x.md"), "markdown\n")
write(os.path.join(R, "a.txt"), "a changed\n")
r1 = call("add", "x.md", "a.txt")
r2 = call("status")
r3 = call("diff", "--cached")
r4 = call("diff", "--cached", "--stat")
r5 = call("commit", "-m", "with drivers configured")
res("commit-with-drivers-configured", all(ok(x) for x in (r1, r2, r3, r4, r5)),
    repr([x["out"][:80] for x in (r1, r5) if not ok(x)]))
write(os.path.join(R, "y.dat"), "filtered\n")
r6 = call("add", "y.dat")
res("filter-attribute-path-refused", refused(r6, "filter attribute"), repr(r6["out"][:150]))
# attribute added only in the working tree, then staged after the file: caught at commit
write(os.path.join(R, ".gitattributes"), "*.md diff=evil\n*.dat filter=evil\n*.cfg filter=evil\n")
write(os.path.join(R, "z.cfg"), "cfg\n")
call("add", "z.cfg")
call("add", ".gitattributes")
r7 = call("commit", "-m", "x")
res("filter-attribute-rechecked-at-commit", refused(r7, "filter attribute"), repr(r7["out"][:150]))
res("no-driver-hook-fsmonitor-pager-gpg-ran", os.listdir(MARK) == [], repr(sorted(os.listdir(MARK))))

# ------------------------------------------------------------ C. symlinks: recorded as links, targets never read
OUT = os.path.join(U, "outside")
write(os.path.join(OUT, "secret.txt"), "HOST-SECRET-CONTENT\n")
R = mkrepo("links")
os.symlink(os.path.join(OUT, "secret.txt"), os.path.join(R, "link-file"))
os.symlink(OUT, os.path.join(R, "link-dir"))
start(R, "links")
ino = Inotify(OUT, os.path.join(OUT, "secret.txt"))
ra = call("add", "link-file", "link-dir")
rb = call("add", "link-dir/secret.txt")
rc_ = call("add", ".")
rd = call("commit", "-m", "links")
ev = ino.events()
t = tree(R, "refs/heads/obl/links")
res("symlink-committed-as-link", ok(ra) and ok(rd) and t.get("link-file", ("",))[0] == "120000"
    and blob(R, t["link-file"][1]) == os.path.join(OUT, "secret.txt").encode()
    and t.get("link-dir", ("",))[0] == "120000", repr(t))
res("path-through-symlinked-dir-refused", refused(rb, "symlink"), repr(rb["out"][:120]))
res("symlink-target-never-opened", ev == 0 and not has_object(R, b"HOST-SECRET-CONTENT\n"), f"(events={ev})")

# ------------------------------------------------------------ D. symlink-swap races during the snapshot
DECOY = os.path.join(U, "decoy")
write(os.path.join(DECOY, "f"), "DECOY-CONTENT\n")
write(os.path.join(DECOY, "g"), "DECOY-G\n")
R = mkrepo("race", {"d/f": "inside\n", "d/g": "inside g\n", "top": "inside top\n"})
os.symlink(DECOY, os.path.join(R, "alt"))
start(R, "race")
decoy_hash = hashlib.sha256(open(os.path.join(DECOY, "f"), "rb").read()).hexdigest()
ino = Inotify(DECOY, os.path.join(DECOY, "f"), os.path.join(DECOY, "g"))
stop = threading.Event()
swaps = [0]


def swapper(x, y, n):
    for _ in range(n):
        if stop.is_set():
            break
        if exchange(x, y):
            swaps[0] += 1


th = threading.Thread(target=swapper, args=(os.path.join(R, "d"), os.path.join(R, "alt"), 200000))
th.start()
outcomes = {"ok": 0, "refused": 0, "other": 0}
t0 = time.time()
for i in range(150):
    for argv in (["add", "d/f"], ["add", "d"], ["add", "."]):
        r = call(*argv)
        outcomes["ok" if ok(r) else "refused" if r["status"] == "refused" else "other"] += 1
stop.set()
th.join(30)
if os.path.islink(os.path.join(R, "d")):
    exchange(os.path.join(R, "d"), os.path.join(R, "alt"))
# final component: d/f swapped between a regular file and a symlink to the decoy file
os.symlink(os.path.join(DECOY, "f"), os.path.join(R, "d", "f-alt"))
stop.clear()
th = threading.Thread(target=swapper, args=(os.path.join(R, "d", "f"), os.path.join(R, "d", "f-alt"), 200000))
th.start()
for i in range(150):
    r = call("add", "d/f")
    outcomes["ok" if ok(r) else "refused" if r["status"] == "refused" else "other"] += 1
stop.set()
th.join(30)
ev = ino.events()
staged_ok = all(v is None or blob(R, v[1].decode()) not in (b"DECOY-CONTENT\n", b"DECOY-G\n")
                for v in b.SESSION.staged.values())
res("symlink-swap-race-decoy-never-read",
    ev == 0 and not has_object(R, b"DECOY-CONTENT\n") and not has_object(R, b"DECOY-G\n") and staged_ok
    and hashlib.sha256(open(os.path.join(DECOY, "f"), "rb").read()).hexdigest() == decoy_hash
    and outcomes["other"] == 0 and not th.is_alive(),
    f"(swaps={swaps[0]}, outcomes={outcomes}, inotify events={ev}, {time.time() - t0:.1f}s)")

# ------------------------------------------------------------ E. FIFOs never hang the broker
R = mkrepo("fifo", {"q": "regular\n"})
os.mkfifo(os.path.join(R, "p"))
start(R, "fifo")
t0 = time.time()
rp = call("add", "p")
rdot = call("add", ".")
res("fifo-explicit-refused-fast", refused(rp, "FIFO") and time.time() - t0 < 10, repr(rp["out"][:100]))
res("fifo-skipped-by-add-dot", ok(rdot) and "skipped p" in rdot["out"], repr(rdot["out"][:100]))
snap = b.Snapshot({}, {}, b.LIMIT_FILE, b.LIMIT_TOTAL)
dfd = os.open(R, os.O_RDONLY | os.O_DIRECTORY)
t0 = time.time()
try:
    snap.read_regular(dfd, b"p", b"p")
    direct = "read"
except b.Refused as e:
    direct = str(e)
os.close(dfd)
res("fifo-open-nonblock-fstat-refuses", "not a regular file" in direct and time.time() - t0 < 5, repr(direct))
os.mkfifo(os.path.join(R, "q-fifo"))
stop.clear()
th = threading.Thread(target=swapper, args=(os.path.join(R, "q"), os.path.join(R, "q-fifo"), 200000))
th.start()
t0 = time.time()
outc = {"ok": 0, "refused": 0, "other": 0}
for i in range(200):
    r = call("add", "q")
    outc["ok" if ok(r) else "refused" if r["status"] == "refused" else "other"] += 1
stop.set()
th.join(30)
res("fifo-swap-race-no-hang", time.time() - t0 < 120 and outc["other"] == 0 and not th.is_alive(),
    f"(outcomes={outc}, {time.time() - t0:.1f}s)")

# ------------------------------------------------------------ F. size limits (lowered for the test)
R = mkrepo("limits")
start(R, "limits")
b.LIMIT_FILE, b.LIMIT_TOTAL = 64 * 1024, 256 * 1024
write(os.path.join(R, "exact.bin"), b"x" * (64 * 1024))
write(os.path.join(R, "big.bin"), b"x" * (64 * 1024 + 1))
res("file-at-limit-ok", ok(call("add", "exact.bin")))
rbig = call("add", "big.bin")
res("file-over-limit-refused", refused(rbig, "per-file limit"), repr(rbig["out"][:100]))
os.remove(os.path.join(R, "big.bin"))
for i in range(5):
    write(os.path.join(R, f"many/{i}.bin"), bytes([65 + i]) * (60 * 1024))
before = dict(b.SESSION.staged)
rtot = call("add", "many")
res("total-limit-refused", refused(rtot, "total limit") and b.SESSION.staged == before, repr(rtot["out"][:100]))
shutil.rmtree(os.path.join(R, "many"))
gpath = os.path.join(R, "grow.bin")
write(gpath, b"g" * (60 * 1024))
stop.clear()


def grower(n):
    with open(gpath, "ab") as f:
        for _ in range(n):
            if stop.is_set():
                break
            f.write(b"g" * 512)
            f.flush()
            time.sleep(0.0005)


th = threading.Thread(target=grower, args=(400,))
th.start()
sizes, gout = [], {"ok": 0, "refused": 0}
for i in range(100):
    r = call("add", "grow.bin")
    gout["ok" if ok(r) else "refused"] += 1
    v = b.SESSION.staged.get(b"grow.bin")
    if v:
        sizes.append(v[2])
stop.set()
th.join(30)
rfin = call("add", "grow.bin")
res("growing-file-never-staged-over-limit", all(s <= 64 * 1024 for s in sizes) and refused(rfin, "per-file limit"),
    f"(outcomes={gout}, max staged={max(sizes) if sizes else 0}, final size={os.path.getsize(gpath)})")
b.LIMIT_FILE, b.LIMIT_TOTAL = 20 * 1024 * 1024, 200 * 1024 * 1024

# ------------------------------------------------------------ G/H. sessions, worktrees, old-value races
R = mkrepo("sessions")
start(R, "dup")
write(os.path.join(R, "a.txt"), "session one\n")
call("add", "a.txt")
ok1 = ok(call("commit", "-m", "s1"))
tip_dup = G(R, "rev-parse", "obl/dup")
start(R, "dup")                              # a second broker that got the same id
write(os.path.join(R, "a.txt"), "session two\n")
call("add", "a.txt")
r2 = call("commit", "-m", "s2")
res("second-session-cannot-write-first-branch", ok1 and refused(r2, "already exists") and
    G(R, "rev-parse", "obl/dup") == tip_dup, repr(r2["out"][:120]))
res("agent-cannot-name-a-branch", refused(call("commit", "-m", "x", "obl/dup")) and
    refused(call("commit", "-m", "x", "--branch=obl/dup")) and G(R, "rev-parse", "obl/dup") == tip_dup)
start(R, "other")
call("add", "a.txt")
res("new-session-own-branch", ok(call("commit", "-m", "other")) and G(R, "rev-parse", "obl/dup") == tip_dup)
wt = os.path.join(U, "wt")
G(R, "worktree", "add", "-q", wt, "obl/other")
write(os.path.join(R, "a.txt"), "while checked out\n")
call("add", "a.txt")
rw = call("commit", "-m", "wt")
G(R, "worktree", "remove", "--force", wt)
res("refused-when-checked-out-in-linked-worktree", refused(rw, "checked out"), repr(rw["out"][:120]))
G(R, "symbolic-ref", "HEAD", "refs/heads/obl/other")
rw2 = call("commit", "-m", "wt2")
G(R, "symbolic-ref", "HEAD", "refs/heads/main")
res("refused-when-checked-out-in-main-worktree", refused(rw2, "checked out"), repr(rw2["out"][:120]))
# old-value race: the branch moves between reading the tip and update-ref
mainsha = G(R, "rev-parse", "main")
b._before_update_ref = lambda: G(R, "update-ref", "refs/heads/obl/other", mainsha)
before_tip = b.SESSION.tip
rr = call("commit", "-m", "race")
b._before_update_ref = None
res("old-value-race-refused", refused(rr, "old-value") and G(R, "rev-parse", "obl/other") == mainsha
    and b.SESSION.tip == before_tip, repr(rr["out"][:150]))
start(R, "fresh")
write(os.path.join(R, "a.txt"), "fresh\n")
call("add", "a.txt")
b._before_update_ref = lambda: G(R, "update-ref", "refs/heads/obl/fresh", mainsha)
rr2 = call("commit", "-m", "race2")
b._before_update_ref = None
res("first-commit-race-refused", refused(rr2, "old-value") and G(R, "rev-parse", "obl/fresh") == mainsha,
    repr(rr2["out"][:150]))

# ------------------------------------------------------------ I. ignored paths and -f
R = mkrepo("ignore", {".gitignore": "*.log\nbuild/\n", "a.txt": "a\n"})
write(os.path.join(R, "keep.log"), "tracked despite the rule\n")
G(R, "add", "-f", "keep.log"); G(R, "commit", "-qm", "keep")
start(R, "ignore")
write(os.path.join(R, "x.log"), "x\n")
write(os.path.join(R, "build/out.o"), "o\n")
write(os.path.join(R, "keep.log"), "tracked, changed\n")
res("ignored-file-refused", refused(call("add", "x.log"), "ignored"))
res("ignored-dir-refused", refused(call("add", "build"), "ignored"))
res("force-refused", refused(call("add", "-f", "x.log"), "-f") and refused(call("add", "--force", "x.log"), "-f"))
rdot = call("add", ".")
stt = call("status")["out"]
res("add-dot-skips-ignored-keeps-tracked", ok(rdot) and "keep.log" in stt and "x.log" not in stt
    and "build" not in stt, repr(stt))

# ------------------------------------------------------------ J. LFS repositories refused
R = mkrepo("lfs", {".gitattributes": "*.bin filter=lfs diff=lfs merge=lfs -text\n", "a.txt": "a\n"})
start(R, "lfs")
write(os.path.join(R, "a.txt"), "b\n")
rl = call("add", "a.txt")
res("lfs-repo-refused", refused(rl, "Git LFS"), repr(rl["out"][:120]))
R = mkrepo("lfs2")
os.makedirs(os.path.join(R, ".git", "lfs"))
start(R, "lfs2")
res("lfs-dir-repo-refused", refused(call("add", "a.txt"), "Git LFS"))

# ------------------------------------------------------------ L/M. nested repos, secrets, control entries
R = mkrepo("nested", {"a.txt": "a\n"})
start(R, "nested")
late = os.path.join(R, "late")
os.makedirs(late)
G(late, "init", "-q")
write(os.path.join(late, "g.txt"), "y\n")
G(late, "add", "g.txt"); G(late, "commit", "-qm", "l")
rn = call("add", ".")
res("late-nested-repo-refused", refused(rn, "nested repository") and not b.SESSION.staged, repr(rn["out"][:100]))
res("refuses-named-nested", refused(call("add", "late"), "nested repository"))
shutil.rmtree(late)
write(os.path.join(R, ".env"), "REAL_HOST_SECRET=dummy-value\n")
write(os.path.join(R, "sub/id_rsa_x"), "dummy key\n")
write(os.path.join(R, "x/.claude/settings.json"), '{"hooks":{}}\n')
write(os.path.join(R, "plain.txt"), "plain\n")
res("secret-file-refused", refused(call("add", ".env"), "secret") and refused(call("add", "sub/id_rsa_x"), "secret"))
for n in ("id_ecdsa", "id_dsa", ".git-credentials", "a.p12", "b.pfx", "c.jks", "d.keystore", "secrets.yml", "secrets.json",
          "service-account-x.json", ".htpasswd", ".pgpass", ".netrc.bak", ".dockercfg", ".docker/config.json",
          "terraform.tfstate", "terraform.tfstate.backup"):
    write(os.path.join(R, "sec", n), "dummy\n")
write(os.path.join(R, "sec/config.json"), "{}\n")
res("more-secret-names-refused", all(refused(call("add", "sec/" + n), "secret") for n in (
    "id_ecdsa", "id_dsa", ".git-credentials", "a.p12", "b.pfx", "c.jks", "d.keystore", "secrets.yml", "secrets.json",
    "service-account-x.json", ".htpasswd", ".pgpass", ".netrc.bak", ".dockercfg", ".docker/config.json",
    "terraform.tfstate", "terraform.tfstate.backup")) and not refused(call("add", "sec/config.json"), "secret"))
res("control-entry-refused", refused(call("add", "x/.claude/settings.json"), "control entry") and
    refused(call("add", "x/.claude"), "control entry"))
# .pem files: a certificate is public (the sandbox doesn't mask it, so it can be staged); one with a private key is a secret
write(os.path.join(R, "certs/ca.pem"), "-----BEGIN CERTIFICATE-----\nPUBLIC-CERT-DATA\n-----END CERTIFICATE-----\n")
write(os.path.join(R, "certs/server.pem"), "-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY-KEY-DATA\n")
res("pem-private-key-refused", refused(call("add", "certs/server.pem"), "secret") and not has_object(R, b"-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY-KEY-DATA\n"))
rpem = call("add", "certs")
res("pem-public-cert-stageable-and-private-skipped-in-directory", ok(rpem) and "certs/ca.pem" in call("status")["out"]
    and "server.pem" not in call("status")["out"] and not has_object(R, b"-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY-KEY-DATA\n"), repr(rpem["out"][:200]))
res("pem-public-cert-named-stageable", ok(call("add", "certs/ca.pem")))
rdot = call("add", ".")
stt = call("status")["out"]
res("add-dot-skips-secret-and-control", ok(rdot) and "plain.txt" in stt and ".env" not in stt and
    ".claude" not in stt and "id_rsa" not in stt and not has_object(R, b"REAL_HOST_SECRET=dummy-value\n"),
    repr(rdot["out"][:200]))
res("path-escapes-refused", refused(call("add", "../outside"), "outside") and
    refused(call("add", "/etc/passwd"), "outside") and refused(call("add", ".git/config"), ".git") and
    refused(call("add", "a.txt", cwd="/etc"), "outside"))
res("unknown-subcommand-and-options-refused", refused(call("-c", "core.pager=sh", "log")) and
    refused(call("log", "--output=/tmp/x")) and refused(call("add", "--chmod=+x", "a.txt")) and
    refused(call("commit", "-m", "x", "--template=/etc/passwd")) and refused(call("diff", "--cached", "--ext-diff")))

# ------------------------------------------------------------ masked files, by identity
R = mkrepo("masked", {"a.txt": "a\n"})
rec = os.path.join(U, "masked-record")
write(os.path.join(R, "conf/.env"), "MASKED_SECRET=dummy-value\n")
st0 = os.stat(os.path.join(R, "conf/.env"))
write(rec, f"{st0.st_dev} {st0.st_ino}\n")
b.setup(R, "masked", STATE, masked=rec)
os.rename(os.path.join(R, "conf/.env"), os.path.join(R, "moved.txt"))      # a name that is no secret name
os.link(os.path.join(R, "moved.txt"), os.path.join(R, "hard.txt"))
write(os.path.join(R, "plain.txt"), "plain\n")
res("moved-masked-file-refused-by-identity", refused(call("add", "moved.txt"), "secret") and
    refused(call("add", "hard.txt"), "secret"))
rdot = call("add", ".")
res("add-dot-skips-moved-masked-file", ok(rdot) and b"moved.txt" not in b.SESSION.staged and
    b"hard.txt" not in b.SESSION.staged and b"plain.txt" in b.SESSION.staged, repr(rdot["out"][:200]))
res("moved-masked-content-never-stored", not has_object(R, b"MASKED_SECRET=dummy-value\n"))
os.unlink(rec)
res("masked-record-missing-refuses", refused(call("add", "plain.txt"), "record of masked files"))

# ------------------------------------------------------------ O. needs approval, nothing run
R = mkrepo("approval", {"a.txt": "a\n"})
G(R, "branch", "feat")
start(R, "approval")
write(os.path.join(R, "a.txt"), "dirty\n")
s0 = user_state(R)
cases = [(["checkout", "-b", "x"], "git-user-state"), (["checkout", "feat"], "git-user-state"),
         (["switch", "feat"], "git-user-state"), (["restore", "a.txt"], "git-user-state"),
         (["reset", "--hard"], "git-user-state"), (["stash"], "git-user-state"),
         (["branch", "-f", "main", "feat"], "git-user-state"), (["tag", "v1"], "git-user-state"),
         (["merge", "feat"], "git-user-state"), (["rebase", "feat"], "git-user-state"),
         (["push"], "git-network"), (["pull"], "git-network"), (["fetch"], "git-network"),
         (["config", "user.name", "x"], "git-config"), (["checkout", "--orphan", "x"], "git-user-state")]
bad = []
for argv, cap in cases:
    r = call(*argv)
    ap_ = r.get("approval", {})
    if not (r["status"] == "needs-approval" and r["rc"] == 126 and ap_.get("capability") == cap and
            ap_.get("op") == argv[0] and ap_.get("argv") == argv and ap_.get("session") == "approval"
            and ap_.get("version") == 1 and ap_.get("kind") == "git"):
        bad.append(argv)
res("needs-approval-structured", not bad, repr(bad))
res("needs-approval-nothing-changed", user_state(R) == s0)

# ------------------------------------------------------------ P. D/F change, unborn HEAD
R = mkrepo("df", {"df": "file\n", "a.txt": "a\n"})
start(R, "df")
os.remove(os.path.join(R, "df"))
write(os.path.join(R, "df/x"), "now a dir\n")
call("add", "-A")
rdf = call("commit", "-m", "df")
tdf = tree(R, "obl/df")
res("dir-file-conflict", ok(rdf) and "df/x" in tdf and "df" not in tdf, repr(sorted(tdf)))
R = os.path.join(U, "unborn")
shutil.rmtree(R, ignore_errors=True)
os.makedirs(R)
G(R, "init", "-q", "-b", "main")
write(os.path.join(R, "first.txt"), "first\n")
start(R, "unborn")
call("add", ".")
ru = call("commit", "-m", "root")
res("unborn-head-root-commit", ok(ru) and G(R, "rev-list", "--count", "obl/unborn") == "1" and
    G(R, "symbolic-ref", "HEAD") == "refs/heads/main" and not os.path.exists(os.path.join(R, ".git/index")))

# ------------------------------------------------------------ R. socket protocol (real broker process)
R = mkrepo("proto", {"a.txt": "a\n"})
sock = os.path.join(U, "proto.sock")
p = subprocess.Popen([sys.executable, os.path.join(here, "broker-git.py"), "--sock", sock, "--project", R,
                      "--log", os.path.join(U, "proto.log"), "--lifetime", "30", "--session-id", "proto",
                      "--state-dir", STATE],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    for _ in range(100):
        if os.path.exists(sock):
            break
        time.sleep(0.1)

    def req(obj, raw=None):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(30)
        s.connect(sock)
        s.sendall(raw if raw is not None else (json.dumps(obj) + "\n").encode())
        d = b""
        while not d.endswith(b"\n"):
            ch = s.recv(65536)
            if not ch:
                break
            d += ch
        s.close()
        return json.loads(d)
    write(os.path.join(R, "a.txt"), "via socket\n")
    x1 = req({"argv": ["add", "a.txt"], "cwd": R, "session": "dup", "branch": "main"})
    x2 = req({"argv": ["commit", "-m", "socket"], "cwd": R})
    x3 = req({"argv": ["switch", "main"], "cwd": R})
    x4 = req(None, raw=b"not json\n")
    res("protocol-ok-response", x1.get("status") == "ok" and x2.get("status") == "ok" and
        x2.get("branch") == "obl/proto" and G(R, "rev-parse", "--verify", "-q", "refs/heads/obl/dup", check=False) == "",
        repr((x1, x2))[:200])
    res("protocol-needs-approval-response", x3.get("status") == "needs-approval" and
        x3.get("approval", {}).get("capability") == "git-user-state", repr(x3)[:200])
    res("protocol-malformed-request", x4.get("status") == "error" and x4.get("rc") == 126, repr(x4))
finally:
    p.terminate()
    p.wait(10)

# ------------------------------------------------------------ S. Yama guard (fake sysctl file reading 0)
fake = os.path.join(U, "fake-yama")
write(fake, "0\n")
os.makedirs(os.path.join(U, "run"), exist_ok=True)
p = subprocess.run([sys.executable, os.path.join(here, "with-yama-path.py"), os.path.join(here, "broker-git.py"), fake,
                    "--sock", os.path.join(U, "run", "y.sock"),
                    "--project", R, "--log", os.path.join(U, "y.log"), "--lifetime", "1"],
                   capture_output=True, text=True, timeout=20)
res("yama-0-refuses-to-start", p.returncode != 0 and "refusing to run" in p.stderr, f"(rc={p.returncode})")
p = subprocess.run([sys.executable, os.path.join(here, "broker-git.py"), "--sock", os.path.join(U, "run", "y2.sock"),
                    "--project", R, "--log", os.path.join(U, "y2.log"), "--lifetime", "1", "--yama", fake],
                   capture_output=True, text=True, timeout=20)
res("yama-path-is-no-command-line-option", p.returncode == 2 and "unrecognized arguments" in p.stderr, f"(rc={p.returncode})")
res("user-global-git-config-unchanged", gitconfig_hash() == GLOBAL_BEFORE)
print(f"broker-unit: {n_pass} pass, {n_fail} fail", flush=True)
