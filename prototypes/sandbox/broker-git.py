#!/usr/bin/env python3
"""Git broker (runs OUTSIDE the sandbox, with the user's privileges).

Inside the sandbox the repo's .git is read-only, so git writes come here. Everything the
sandbox sends (argv, cwd, file contents, names, symlinks) is attacker-controlled.
Design and protocol: docs/git-broker.md. In short:

- The agent commits only on its own branch, refs/heads/obl/<session-id>. The session id
  is generated here; the agent can't name a branch. The user's HEAD, index, working tree
  and branches are never written.
- `add` never runs `git add`. The broker reads each file itself through descriptors
  (fdpath.open_rel; files opened O_RDONLY|O_NONBLOCK|O_NOFOLLOW, fstat S_ISREG; symlinks
  recorded as mode 120000 with the readlinkat target, never followed; FIFOs, sockets and
  devices refused; per-file and total size limits enforced while reading) and stores the
  bytes with `git hash-object --no-filters -w --stdin`. No clean/smudge/process filter,
  textconv, external diff, LFS or eol conversion runs on the host.
- `commit` seeds a temporary GIT_INDEX_FILE from the parent tree (first commit: the user's
  HEAD at that moment; later: the obl tip) with `ls-tree | update-index --index-info`,
  applies the staged entries the same way, then write-tree, commit-tree and update-ref
  with an old-value check.
- Every host git call: fixed argv built here, hooks off, fsmonitor off, core.pager=cat,
  -c safe.bareRepository=explicit, protocol.allow=never, a clean environment (no inherited
  GIT_*), explicit --git-dir/--work-tree resolved at startup; diff-family calls also get
  --no-textconv --no-ext-diff.
- Operations on the user's state (checkout/switch/restore/reset/stash, branch/tag writes,
  merge/rebase, push/pull/fetch, config, ...) are not run: the reply is a structured
  "needs-approval" response.

Caller identity (enforced): with --sandbox-info, only processes in the obl sandbox's PID
namespace are served (bwrap --info-fd reports the sandbox's child pid; the peer's pid comes
from SO_PEERCRED). Fails closed when Yama ptrace_scope < 1.

Protocol: one JSON line {"argv": [...], "cwd": "/abs/dir"} -> one JSON line
{"rc": int, "out": str, "status": "ok"|"refused"|"needs-approval"|"error", ...}.
Fixed lifetime (--lifetime) so it cannot outlive a test.
"""
import argparse, hashlib, json, os, posixpath, re, secrets, shutil, signal, socket, socketserver
import stat, struct, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fdpath  # noqa: E402

GIT = "/usr/bin/git"
LIMIT_FILE = 20 * 1024 * 1024        # per file, enforced while reading
LIMIT_TOTAL = 200 * 1024 * 1024      # bytes read by one add, and size of the whole staged set
LIMIT_ENTRIES = 100000               # directory entries visited by one add
MAX_DEPTH = 400
MSG_MAX = 10000
OUT_MAX = 256 * 1024

# Same names as obl-sandbox-run. Control entries are pinned, placeholdered or quarantined in
# the sandbox; the broker never stages them. Secret names are masked with /dev/null inside the
# sandbox but are real files on the host, so the broker never reads them.
CONTROL = {b".git", b".obl", b".opencode", b".agents", b".claude", b".codex", b".vscode",
           b".idea", b".zed", b".cursor", b".devcontainer", b".husky", b".envrc", b".mcp.json"}
SECRET_RE = re.compile(rb"\A(?:\.env|\.env\..*|.*\.key|id_rsa.*|id_ed25519.*|id_ecdsa.*|id_dsa.*|\.netrc.*|_netrc|\.npmrc"
                       rb"|\.pypirc|\.git-credentials|\.htpasswd|\.pgpass|\.dockercfg|.*\.p12|.*\.pfx|.*\.jks"
                       rb"|.*\.keystore|secrets\.(?:ya?ml|json)|credentials\.json|service-account.*\.json"
                       rb"|terraform\.tfstate.*)\Z", re.S)
SECRET_DIR_FILES = {b".docker": {b"config.json"}}      # .docker/config.json: registry credentials
# Same rule as control-watcher.py: a .pem file is a secret only if it holds a private key (certificate
# bundles are public and stay readable, and so stageable). Judged on the bytes read, see read_regular().
PRIVATE_KEY = b"PRIVATE KEY"

# Not run by the broker: they need the user's approval (capability -> ops).
APPROVAL = {
    "git-user-state": {"checkout", "switch", "restore", "reset", "stash", "rm", "mv", "merge",
                       "rebase", "cherry-pick", "revert", "am", "branch", "tag", "update-ref",
                       "symbolic-ref", "notes", "replace", "worktree", "bisect", "read-tree",
                       "update-index", "gc", "prune", "repack", "filter-branch", "apply"},
    "git-network": {"push", "pull", "fetch", "clone", "ls-remote", "submodule", "lfs"},
    "git-config": {"config", "remote"},
}
OP_CAP = {op: cap for cap, ops in APPROVAL.items() for op in ops}
CAP_TEXT = {
    "git-user-state": "changes your checked-out branch, HEAD, index, working tree or your own "
                      "branches/tags (outside the agent's branch)",
    "git-network": "talks to a remote",
    "git-config": "changes repository configuration",
}

ROOT = None        # str, realpath of the project
ROOTFD = -1
GITDIR = None      # absolute git dir resolved at startup (None: no usable repo at ROOT)
REPO_ERR = None
OBJFMT = "sha1"
FILEMODE = True
STATE_DIR = None
MASKED_FILE = None   # record of masked files (see masked_ids())
AUTHOR = ("obl", "obl@localhost")
SESSION = None
LOCK = threading.Lock()
_before_update_ref = None   # test hook (unit tests only; not reachable from a request)


class Refused(Exception):
    pass


class Secret(Refused):
    """A file that must not be staged because of what it holds (a .pem with a private key)."""


class NeedsApproval(Exception):
    def __init__(self, op, cap, argv, rel_cwd):
        super().__init__(op)
        self.op, self.cap, self.argv, self.rel_cwd = op, cap, argv, rel_cwd


class Beyond(Exception):
    """A directory on the path is a symlink or not a directory."""


class Session:
    def __init__(self, sid):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}", sid):
            raise ValueError("bad session id")
        self.id = sid
        self.ref = b"refs/heads/obl/" + sid.encode()
        self.branch = "obl/" + sid
        self.tip = None          # our last commit (bytes oid); None until the first commit
        self.base = None         # parent of our first commit
        self.staged = {}         # rel path (bytes) -> (mode, oid, size) or None (deletion)


# ---------------------------------------------------------------- host git

BASE_CFG = []
for _kv in ("core.hooksPath=/dev/null", "core.fsmonitor=false", "core.untrackedCache=false",
            "core.splitIndex=false", "index.sparse=false", "core.sparseCheckout=false",
            "core.pager=cat", "safe.bareRepository=explicit", "protocol.allow=never", "gc.auto=0",
            "maintenance.auto=false", "commit.gpgSign=false"):
    BASE_CFG += ["-c", _kv]
DIFF_SAFE = ["--no-textconv", "--no-ext-diff", "--no-color"]


def genv(index=None, literal=True):
    """Clean environment: nothing inherited except HOME (global config: identity, excludes)."""
    e = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/"), "LANG": "C.UTF-8",
         "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
         "GIT_LITERAL_PATHSPECS": "1", "GIT_NO_LAZY_FETCH": "1",
         "GIT_AUTHOR_NAME": AUTHOR[0], "GIT_AUTHOR_EMAIL": AUTHOR[1],
         "GIT_COMMITTER_NAME": AUTHOR[0], "GIT_COMMITTER_EMAIL": AUTHOR[1]}
    if index:
        e["GIT_INDEX_FILE"] = index
    if not literal:      # check-ignore takes paths, not pathspecs, and rejects pathspec magic
        del e["GIT_LITERAL_PATHSPECS"]
    return e


def git(args, inp=None, index=None, check=True, timeout=60, literal=True):
    """Run host git with a fixed argv. Returns (rc, stdout bytes, stderr bytes)."""
    loc = ["--git-dir=" + GITDIR, "--work-tree=" + ROOT] if GITDIR else ["-C", ROOT]
    p = subprocess.run([GIT] + loc + BASE_CFG + args, cwd=ROOT, env=genv(index, literal), input=inp,
                       capture_output=True, timeout=timeout,
                       stdin=None if inp is not None else subprocess.DEVNULL)
    if check and p.returncode != 0:
        raise Refused(f"git {args[0]} failed: {p.stderr.decode('utf-8', 'replace').strip()[-500:]}")
    return p.returncode, p.stdout, p.stderr


def zero_oid():
    return b"0" * (64 if OBJFMT == "sha256" else 40)


def blob_oid(data):
    """Git's object id of a blob (documented object format: "blob <size>\\0<data>")."""
    h = hashlib.sha256() if OBJFMT == "sha256" else hashlib.sha1()
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest().encode()


def rev(name):
    rc, out, _ = git(["rev-parse", "--verify", "-q", "--end-of-options", name], check=False)
    return out.strip() if rc == 0 and out.strip() else None


def head_commit():
    return rev("HEAD^{commit}")


_tree_cache = {}


def tree_entries(commit):
    """{path: (mode, type, oid)} of a commit's tree (empty for None)."""
    if commit is None:
        return {}
    if commit not in _tree_cache:
        _, out, _ = git(["ls-tree", "-r", "-z", "--full-tree", commit.decode()])
        ent = {}
        for rec in out.split(b"\0"):
            if rec:
                meta, path = rec.split(b"\t", 1)
                mode, typ, oid = meta.split(b" ")
                ent[path] = (mode, typ, oid)
        if len(_tree_cache) > 8:
            _tree_cache.clear()
        _tree_cache[commit] = ent
    return _tree_cache[commit]


def user_index():
    """{path: (mode, oid, stage)} of the user's index (read only; GIT_OPTIONAL_LOCKS=0)."""
    _, out, _ = git(["ls-files", "-s", "-z"])
    ent = {}
    for rec in out.split(b"\0"):
        if rec:
            meta, path = rec.split(b"\t", 1)
            mode, oid, stage = meta.split(b" ")
            if path not in ent or stage == b"0":
                ent[path] = (mode, oid, stage)
    return ent


def init_repo():
    global GITDIR, REPO_ERR, OBJFMT, FILEMODE
    GITDIR, REPO_ERR = None, None
    rc, out, _ = git(["rev-parse", "--is-bare-repository", "--absolute-git-dir", "--show-toplevel",
                      "--show-object-format"], check=False)
    lines = out.decode("utf-8", "surrogateescape").splitlines()
    if rc != 0 or len(lines) != 4:
        REPO_ERR = "the project root is not a git repository"
        return
    bare, gd, top, fmt = lines
    if bare != "false" or os.path.realpath(top) != ROOT:
        REPO_ERR = "the project root is not the top of a git work tree"
        return
    GITDIR, OBJFMT = gd, fmt
    _, out, _ = git(["config", "--type=bool", "--get", "core.fileMode"], check=False)
    FILEMODE = out.strip() != b"false"


# ---------------------------------------------------------------- rendering

def q(path):
    """One-line rendering of a bytes path: C-style quoting (like git's core.quotePath) when it
    has control characters, quotes, backslashes or invalid UTF-8."""
    try:
        s = path.decode("utf-8")
        if not any(c in s for c in '"\\') and all(c.isprintable() for c in s):
            return s
    except UnicodeDecodeError:
        pass
    out = []
    for b in path:
        c = chr(b)
        if c in '"\\':
            out.append("\\" + c)
        elif 0x20 <= b < 0x7f:
            out.append(c)
        else:
            out.append("\\%03o" % b)
    return '"' + "".join(out) + '"'


def short(oid):
    return oid.decode()[:10] if oid else "(none)"


# ---------------------------------------------------------------- paths (lexical only)

def rel_cwd(cwd):
    """The request's cwd as a project-relative bytes prefix (must be inside ROOT)."""
    if not cwd:
        return b""
    c = posixpath.normpath(os.fsencode(cwd))
    r = os.fsencode(ROOT)
    if c == r:
        return b""
    if not c.startswith(r + b"/"):
        raise Refused("current directory is outside the project")
    return c[len(r) + 1:]


def resolve(prefix, arg):
    """Agent path argument -> normalised project-relative bytes path. Lexical only: the
    filesystem is only ever touched through descriptors (fdpath)."""
    p = os.fsencode(arg)
    if b"\0" in p or not p:
        raise Refused("empty path or NUL in path")
    r = os.fsencode(ROOT)
    full = posixpath.normpath(p if p.startswith(b"/") else posixpath.join(r, prefix, p))
    if full == r:
        return b""
    if not full.startswith(r + b"/"):
        raise Refused(f"path outside project: {q(p)}")
    return full[len(r) + 1:]


def name_reason(rel):
    """Why a path is never staged, judged from its components alone (None: fine)."""
    comps = rel.split(b"/") if rel else []
    if b".git" in comps:
        return "path inside .git"
    if any(c in CONTROL for c in comps):
        return "control entry (.claude, .vscode, ...); commit it yourself outside obl"
    if comps and (SECRET_RE.match(comps[-1]) or (len(comps) > 1 and comps[-1] in SECRET_DIR_FILES.get(comps[-2], ()))):
        return "secret file (masked in the sandbox); obl never reads it"
    return None


_masked_cache = {}


def masked_ids():
    """(dev, ino) of every file the sandbox was started with masked (obl-sandbox-run writes them
    to INFO-FILE.masked). A masked file that was moved still has its identity: its content is
    never read, whatever the path or name. None when no record is configured; a configured
    record that can't be read refuses every file (fail closed)."""
    if not MASKED_FILE:
        return None
    try:
        st = os.stat(MASKED_FILE)
        key = (st.st_mtime_ns, st.st_size, st.st_ino)
        if _masked_cache.get("key") != key:
            with open(MASKED_FILE) as f:
                _masked_cache["ids"] = {tuple(int(x) for x in ln.split()) for ln in f if ln.strip()}
            _masked_cache["key"] = key
        return _masked_cache["ids"]
    except (OSError, ValueError):
        raise Refused("the record of masked files is missing or unreadable; refusing to stage anything")


def under(p, top):
    return top == b"" or p == top or p.startswith(top + b"/")


# ---------------------------------------------------------------- snapshot (descriptors only)

class Snapshot:
    """The changes of one add, relative to the base tree. Reads through descriptors only."""

    def __init__(self, base_tree, prev, limit_file, limit_total):
        self.tree, self.prev = base_tree, prev
        self.tracked_dirs = set()
        for p in base_tree:
            parts = p.split(b"/")
            for i in range(1, len(parts)):
                self.tracked_dirs.add(b"/".join(parts[:i]))
        self.limit_file, self.limit_total = limit_file, limit_total
        self.masked = masked_ids()
        self.read_total = 0
        self.entries = 0
        self.changes = {}        # rel -> (mode, oid, data, size) | None (deletion)
        self.unstage = set()     # previously staged paths that now match the base or are gone
        self.present = set()     # paths found on disk under walked targets
        self.skip_prefix = []    # paths skipped as a whole (their tree entries stay unchanged)
        self.notes = []

    def is_masked(self, st):
        return self.masked is not None and (st.st_dev, st.st_ino) in self.masked

    def tracked(self, rel):
        return rel in self.tree or rel in self.tracked_dirs

    # -- reading one entry
    def read_entry(self, rel):
        """(mode, data) for a regular file or symlink at rel, None if absent. Never follows a
        symlink; raises Beyond if a directory on the path is a symlink/non-directory."""
        parent, name = fdpath.split(rel)
        try:
            dfd = fdpath.open_rel(ROOTFD, parent)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise Beyond(os.strerror(e.errno or 0))
        try:
            st = fdpath.lstat_at(dfd, name)
            if st is None:
                return None
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.fsencode(os.readlink(name, dir_fd=dfd))
                except OSError as e:
                    raise Refused(f"{q(rel)} changed during the snapshot ({os.strerror(e.errno or 0)})")
                self.count(len(target), rel)
                return b"120000", target
            if not stat.S_ISREG(st.st_mode):
                raise Refused(f"{q(rel)}: not a regular file or symlink (FIFO, socket, device or "
                              f"directory); refused")
            return self.read_regular(dfd, name, rel)
        finally:
            os.close(dfd)

    def read_regular(self, dfd, name, rel):
        try:
            fd = os.open(name, fdpath.FILEFLAGS, dir_fd=dfd)
        except OSError as e:
            raise Refused(f"{q(rel)}: cannot open ({os.strerror(e.errno or 0)}); refused")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise Refused(f"{q(rel)}: not a regular file (changed during the snapshot); refused")
            if self.is_masked(st):
                raise Refused(f"{q(rel)} is a secret file (masked in the sandbox); obl never reads it")
            chunks, n = [], 0
            while True:
                try:
                    b = os.read(fd, min(1 << 20, self.limit_file + 1 - n))
                except BlockingIOError:
                    raise Refused(f"{q(rel)}: read would block; refused")
                if not b:
                    break
                n += len(b)
                self.count(len(b), rel)
                if n > self.limit_file:
                    raise Refused(f"{q(rel)}: larger than the per-file limit ({self.limit_file} "
                                  f"bytes); refused")
                chunks.append(b)
            if name.endswith(b".pem") and PRIVATE_KEY in b"".join(chunks):
                raise Secret(f"{q(rel)} is a secret file (a .pem with a private key; masked in the sandbox); obl never stages it")
            if FILEMODE:
                mode = b"100755" if st.st_mode & stat.S_IXUSR else b"100644"
            else:
                old = self.tree.get(rel)
                mode = old[0] if old and old[0] in (b"100644", b"100755") else b"100644"
            return mode, b"".join(chunks)
        finally:
            os.close(fd)

    def count(self, n, rel):
        self.read_total += n
        if self.read_total > self.limit_total:
            raise Refused(f"snapshot larger than the total limit ({self.limit_total} bytes) at "
                          f"{q(rel)}; refused")

    def stage_file(self, rel, explicit):
        try:
            got = self.read_entry(rel)
        except Beyond as e:
            if explicit:
                raise Refused(f"{q(rel)}: a directory on the path is a symlink or not a directory "
                              f"({e}); refused")
            got = None   # like git: a tracked path beyond a symlink no longer exists
        except Secret as e:
            if explicit:
                raise
            self.skip(rel, "secret file (a .pem with a private key; masked in the sandbox); obl never stages it")
            return
        if got is None:
            self.gone(rel, explicit)
            return
        self.present.add(rel)
        mode, data = got
        oid = blob_oid(data)
        old = self.tree.get(rel)
        if old and old[0] == mode and old[2] == oid:
            self.changes.pop(rel, None)
            self.unstage.add(rel)
            return
        self.changes[rel] = (mode, oid, data, len(data))

    def gone(self, rel, explicit):
        """rel doesn't exist (as a file or symlink) any more."""
        hit = False
        for p in list(self.tree):
            if under(p, rel) and not self.kept(p):
                self.changes[p] = None
                hit = True
        for p in self.prev:
            if under(p, rel) and p not in self.tree:
                self.unstage.add(p)
                hit = True
        if explicit and not hit:
            raise Refused(f"pathspec {q(rel)} did not match any files")

    def kept(self, p):
        """Tree entries never changed by an add: gitlinks, control entries, secrets."""
        return self.tree[p][0] == b"160000" or name_reason(p) is not None

    # -- directory expansion
    def list_dir(self, rel):
        try:
            dfd = fdpath.open_rel(ROOTFD, rel)
        except OSError as e:
            raise Refused(f"{q(rel) if rel else '.'}: changed during the snapshot or goes through a "
                          f"symlink ({os.strerror(e.errno or 0)}); refused")
        try:
            out = []
            for name in os.listdir(dfd):
                name = os.fsencode(name)
                self.entries += 1
                if self.entries > LIMIT_ENTRIES:
                    raise Refused(f"more than {LIMIT_ENTRIES} entries to scan; name paths explicitly")
                out.append((name, fdpath.lstat_at(dfd, name)))
            return out
        finally:
            os.close(dfd)

    def walk(self, top, tracked_only=False):
        """Stage everything under directory top (b"" = project root), like `git add <dir>`:
        new, modified and deleted files. Ignored entries, control entries, secret names and
        special files are skipped; a nested repository refuses the whole add."""
        if tracked_only:
            for p in sorted(self.tree):
                if under(p, top) and not self.kept(p):
                    self.stage_file(p, explicit=False)
            return
        level, depth = [top], 0
        while level:
            depth += 1
            if depth > MAX_DEPTH:
                raise Refused("directory tree too deep")
            cand = []                       # (rel, name, parent, st)
            for d in level:
                ents = self.list_dir(d)
                if d and b".git" in {n for n, _ in ents}:
                    if self.tree.get(d, (b"",))[0] == b"160000":
                        self.skip(d, "registered submodule left unchanged")
                        continue
                    raise Refused(f"nested repository at {q(d)}; obl never stages nested repositories "
                                  f"(name other paths explicitly)")
                for name, st in ents:
                    rel = d + b"/" + name if d else name
                    if st is None or (d == b"" and name == b".git"):
                        continue
                    if self.tree.get(rel, (b"",))[0] == b"160000":
                        self.skip(rel, None)
                        continue
                    cand.append((rel, name, d, st))
            untracked = [rel for rel, _, _, st in cand
                         if not (self.tracked(rel) if stat.S_ISDIR(st.st_mode) else rel in self.tree)]
            ign = ignored(untracked)
            level = []
            for rel, name, d, st in cand:
                if rel in ign:
                    self.skip(rel, None)
                    continue
                why = name_reason(rel)
                if why is None and not stat.S_ISDIR(st.st_mode) and self.is_masked(st):
                    why = "secret file (masked in the sandbox); obl never reads it"
                if why:
                    # root control dirs are the pinned entries and placeholders: no note
                    self.skip(rel, why if (d or name not in CONTROL) else None)
                    continue
                if stat.S_ISDIR(st.st_mode):
                    level.append(rel)
                elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                    self.stage_file(rel, explicit=False)
                else:
                    self.skip(rel, "special file (FIFO, socket or device) skipped")
        self.deletions_under(top)

    def skip(self, rel, why):
        self.skip_prefix.append(rel)
        if why:
            self.notes.append(f"skipped {q(rel)}: {why}")

    def deletions_under(self, top):
        def skipped(p):
            return any(under(p, s) for s in self.skip_prefix)
        for p in self.tree:
            if under(p, top) and p not in self.present and p not in self.changes \
                    and not skipped(p) and not self.kept(p):
                self.changes[p] = None
        for p in self.prev:
            if under(p, top) and p not in self.tree and p not in self.present and not skipped(p):
                self.unstage.add(p)


def ignored(paths):
    """Subset of untracked project-relative paths that .gitignore rules exclude, via
    `git check-ignore` (files tracked in the user's index are never reported)."""
    if not paths:
        return set()
    rc, out, err = git(["check-ignore", "-z", "--stdin"], inp=b"\0".join(paths) + b"\0", check=False,
                       literal=False)
    if rc not in (0, 1):
        raise Refused(f"ignore check failed (did the tree change during the snapshot?): "
                      f"{err.decode('utf-8', 'replace').strip()[-300:]}")
    return {p for p in out.split(b"\0") if p}


# ---------------------------------------------------------------- repo-level checks

LFS_MSG = ("this repository uses Git LFS; obl's broker stores raw bytes and does not run LFS, so it "
           "refuses to commit here. Commit these changes yourself outside obl.")


def lfs_check(commits):
    """Refuse LFS repositories: .git/lfs exists, or a .gitattributes in the given commits'
    trees or in .git/info/attributes names filter=lfs."""
    if os.path.isdir(os.path.join(GITDIR, "lfs")):
        raise Refused(LFS_MSG)
    try:
        with open(os.path.join(GITDIR, "info", "attributes"), "rb") as f:
            if b"filter=lfs" in f.read(1 << 20):
                raise Refused(LFS_MSG)
    except OSError:
        pass
    oids = set()
    for c in commits:
        for p, (mode, typ, oid) in tree_entries(c).items():
            if typ == b"blob" and (p == b".gitattributes" or p.endswith(b"/.gitattributes")):
                oids.add(oid)
    if oids:
        _, out, _ = git(["cat-file", "--batch"], inp=b"\n".join(sorted(oids)) + b"\n")
        if b"filter=lfs" in out:
            raise Refused(LFS_MSG)


def filter_check(paths, trees):
    """Refuse paths with a `filter` attribute (LFS, git-crypt, ...). Attributes are read from
    tree objects only (`check-attr --source`: the would-be commit's tree and the user's HEAD
    tree), never from the working tree. check-attr reads attributes; it runs nothing."""
    if not paths:
        return
    inp = b"\0".join(paths) + b"\0"
    found = {}
    for t in trees:
        _, out, _ = git(["check-attr", "--source=" + t.decode(), "-z", "--stdin", "filter"], inp=inp)
        f = out.split(b"\0")
        for i in range(0, len(f) - 2, 3):
            if f[i + 2] not in (b"unspecified", b"unset"):
                found[f[i]] = f[i + 2]
    if found:
        if any(v == b"lfs" for v in found.values()):
            raise Refused(LFS_MSG)
        lst = ", ".join(f"{q(p)} (filter={q(v)})" for p, v in sorted(found.items())[:20])
        raise Refused(f"these paths have a filter attribute: {lst}. obl does not run filters on the "
                      f"host and would store raw bytes; commit them yourself outside obl.")


def worktree_check():
    _, out, _ = git(["worktree", "list", "--porcelain", "-z"])
    if b"branch " + SESSION.ref in out.split(b"\0"):
        raise Refused(f"{SESSION.branch} is checked out in a worktree; obl does not commit to a "
                      f"checked-out branch")


# ---------------------------------------------------------------- trees and commits

def write_blob(data, oid):
    _, out, _ = git(["hash-object", "--no-filters", "-w", "--stdin"], inp=data)
    if out.strip() != oid:
        raise Refused("object id mismatch while storing a blob")


def current_base():
    return SESSION.tip if SESSION.tip else head_commit()


def build_tree(parent, staged):
    """Tree oid of parent's tree plus the staged entries, via a temporary index."""
    fd, idx = tempfile.mkstemp(prefix="index-", dir=STATE_DIR)
    os.close(fd)
    os.unlink(idx)    # git creates it
    try:
        if parent:
            _, lst, _ = git(["ls-tree", "-r", "-z", "--full-tree", parent.decode()])
            git(["update-index", "--add", "--replace", "-z", "--index-info"], inp=lst, index=idx)
        recs = [b"0 " + zero_oid() + b"\t" + p for p, v in sorted(staged.items()) if v is None]
        recs += [v[0] + b" " + v[1] + b"\t" + p for p, v in sorted(staged.items()) if v is not None]
        if recs:
            git(["update-index", "--add", "--replace", "-z", "--index-info"],
                inp=b"\0".join(recs) + b"\0", index=idx)
        _, out, _ = git(["write-tree"], index=idx)
        return out.strip()
    finally:
        for f in (idx, idx + ".lock"):
            try:
                os.unlink(f)
            except FileNotFoundError:
                pass


def tree_of(commit):
    if commit:
        return rev(commit.decode() + "^{tree}")
    _, out, _ = git(["hash-object", "-t", "tree", "-w", "--stdin"], inp=b"")
    return out.strip()


def resolve_parent():
    """(parent commit or None, expected old ref value) for the next obl commit."""
    cur = rev(SESSION.ref.decode())
    if SESSION.tip is None:
        if cur:
            raise Refused(f"{SESSION.branch} already exists and was not created by this session; "
                          f"nothing committed")
        return head_commit(), zero_oid()
    if cur != SESSION.tip:
        raise Refused(f"{SESSION.branch} was moved outside this session (expected {short(SESSION.tip)}, "
                      f"found {short(cur)}); nothing committed")
    return SESSION.tip, SESSION.tip


def commit_notice(paths):
    """Paths in this commit that also have uncommitted changes in the user's working tree or
    index. obl can't tell who made them (the agent works in the same tree)."""
    if not paths:
        return None
    uidx = user_index()
    head = tree_entries(head_commit())
    flagged = []
    for p in sorted(paths):
        v, i, h = SESSION.staged.get(p), uidx.get(p), head.get(p)
        why = []
        if (i and (i[0], i[1], i[2])) != (h and (h[0], h[2], b"0")):
            why.append("index")
        if (v and (v[0], v[1])) != (i and (i[0], i[1])):
            why.append("working tree" if i else "untracked")
        if why:
            flagged.append(f"  {q(p)} ({', '.join(why)})")
    if not flagged:
        return None
    return ("obl: notice: paths that also have uncommitted changes in your working tree / index "
            "(this commit includes their current content; your files, index and branches are "
            "unchanged):\n" + "\n".join(flagged[:200]) + ("\n  ..." if len(flagged) > 200 else "") + "\n")


# ---------------------------------------------------------------- operations

def op_add(args, prefix):
    if GITDIR is None:
        raise Refused(REPO_ERR)
    all_ = update = dry = verbose = False
    paths, opts_done = [], False
    for a in args:
        if opts_done or not a.startswith("-") or a == "-":
            paths.append(a)
        elif a == "--":
            opts_done = True
        elif a in ("-A", "--all", "--no-ignore-removal"):
            all_ = True
        elif a in ("-u", "--update"):
            update = True
        elif a in ("-n", "--dry-run"):
            dry = True
        elif a in ("-v", "--verbose"):
            verbose = True
        elif a in ("-f", "--force"):
            raise Refused("-f/--force is not allowed: ignored paths are never staged through obl")
        else:
            raise Refused(f"add option not allowed: {a}")
    if not paths and not (all_ or update):
        return 0, "Nothing specified, nothing added.\n", None
    targets = [resolve(prefix, p) for p in paths] if paths else [b""]
    base, head = current_base(), head_commit()
    lfs_check([c for c in {base, head} if c])
    snap = Snapshot(tree_entries(base), SESSION.staged, LIMIT_FILE, LIMIT_TOTAL)
    uidx = None
    for rel in targets:
        st = os.fstat(ROOTFD)
        if rel:
            why = name_reason(rel)
            if why:
                raise Refused(f"{why}: {q(rel)}")
            parent, name = fdpath.split(rel)
            try:
                dfd = fdpath.open_rel(ROOTFD, parent)
            except FileNotFoundError:
                dfd = None
            except OSError as e:
                raise Refused(f"{q(rel)}: a directory on the path is a symlink or not a directory "
                              f"({os.strerror(e.errno or 0)}); refused")
            try:
                st = fdpath.lstat_at(dfd, name) if dfd is not None else None
            finally:
                if dfd is not None:
                    os.close(dfd)
        if st is None:
            snap.gone(rel, explicit=True)
            continue
        if rel and not snap.tracked(rel):
            if uidx is None:
                uidx = user_index()
            if rel not in uidx and rel in ignored([rel]):
                raise Refused(f"{q(rel)} is ignored by a .gitignore rule; obl does not stage ignored "
                              f"paths (and -f is not allowed)")
        if stat.S_ISDIR(st.st_mode):
            if rel and snap.tree.get(rel, (b"",))[0] == b"160000":
                snap.notes.append(f"skipped {q(rel)}: registered submodule left unchanged")
                continue
            if rel and b".git" in {n for n, _ in snap.list_dir(rel)}:
                raise Refused(f"nested repository at {q(rel)}; obl never stages nested repositories")
            snap.walk(rel, tracked_only=update and not all_)
        elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            if update and not all_ and rel not in snap.tree:
                continue          # -u: tracked paths only
            snap.stage_file(rel, explicit=True)
        else:
            raise Refused(f"{q(rel)}: not a regular file or symlink (FIFO, socket or device); refused")
    new_staged = {p: v for p, v in SESSION.staged.items() if p not in snap.unstage}
    for p, v in snap.changes.items():
        new_staged[p] = None if v is None else (v[0], v[1], v[3])
    if sum(v[2] for v in new_staged.values() if v) > LIMIT_TOTAL:
        raise Refused(f"the staged set would exceed the total limit ({LIMIT_TOTAL} bytes); refused")
    for p, v in snap.changes.items():
        if v is not None:
            write_blob(v[2], v[1])
    changed = sorted(p for p, v in snap.changes.items() if v is not None)
    if changed:
        filter_check(changed, [build_tree(base, new_staged)] + ([tree_of(head)] if head else []))
    lines = [f"{'remove' if snap.changes[p] is None else 'add'} {q(p)}" for p in sorted(snap.changes)]
    if dry:
        return 0, "".join(l + "\n" for l in lines + snap.notes), None
    SESSION.staged = new_staged
    out = [l + "\n" for l in (lines if verbose else [])] + [f"obl: {n}\n" for n in snap.notes]
    return 0, "".join(out), None


def op_commit(args, prefix):
    if GITDIR is None:
        raise Refused(REPO_ERR)
    msgs, all_, allow_empty = [], False, False
    i = 0
    while i < len(args):
        t = args[i]
        if t in ("-m", "--message") and i + 1 < len(args):
            msgs.append(args[i + 1])
            i += 2
            continue
        if t.startswith("--message="):
            msgs.append(t.split("=", 1)[1])
        elif t.startswith("-m") and len(t) > 2:
            msgs.append(t[2:])
        elif t in ("-a", "--all"):
            all_ = True
        elif t == "--allow-empty":
            allow_empty = True
        elif t in ("-q", "--quiet"):
            pass
        elif t == "--amend":
            raise Refused("--amend is not supported; make a new commit on the obl branch")
        else:
            raise Refused(f"commit option not allowed: {t} (stage paths with `git add` first)")
        i += 1
    if not msgs:
        raise Refused("a commit message is required (-m MSG); obl does not open an editor")
    msg = "\n\n".join(m.strip() for m in msgs).strip() + "\n"
    if len(msg) > MSG_MAX or "\0" in msg:
        raise Refused("commit message too long or contains NUL")
    if all_:
        op_add(["-u"], b"")
    worktree_check()
    git(["check-ref-format", SESSION.ref.decode()])
    parent, old = resolve_parent()
    lfs_check([c for c in {parent, head_commit()} if c])
    tree = build_tree(parent, SESSION.staged)
    head = head_commit()
    filter_check(sorted(p for p, v in SESSION.staged.items() if v is not None),
                 [tree] + ([tree_of(head)] if head else []))
    if tree == tree_of(parent) and not allow_empty:
        return 1, f"On branch {SESSION.branch} (agent branch): nothing to commit\n", None
    notice = commit_notice(list(SESSION.staged))
    cargs = ["commit-tree", "--no-gpg-sign", tree.decode()] + (["-p", parent.decode()] if parent else [])
    _, out, _ = git(cargs, inp=msg.encode("utf-8", "surrogateescape"))
    new = out.strip()
    if _before_update_ref:
        _before_update_ref()
    rc, _, err = git(["update-ref", "-m", "obl: agent commit", SESSION.ref.decode(), new.decode(),
                      old.decode()], check=False)
    if rc != 0:
        raise Refused(f"{SESSION.branch} changed while committing (old-value check failed); nothing "
                      f"committed: {err.decode('utf-8', 'replace').strip()[-300:]}")
    if SESSION.tip is None:
        SESSION.base = parent
    SESSION.tip = new
    n = len(SESSION.staged)
    SESSION.staged = {}
    first = msg.splitlines()[0][:72]
    out = (f"[{SESSION.branch} {short(new)}] {first}\n {n} path{'s' if n != 1 else ''} changed\n"
           f"obl: committed to the agent branch {SESSION.branch}; your branch, HEAD, index and "
           f"working tree are unchanged.\n")
    if notice:
        sys.stderr.write(notice)
    return 0, out + (notice or ""), notice


def staged_rows():
    base = current_base()
    tree = tree_entries(base)
    rows = []
    for p in sorted(SESSION.staged):
        v = SESSION.staged[p]
        if v is None:
            rows.append(("D", "deleted:   ", p))
        elif p not in tree:
            rows.append(("A", "new file:  ", p))
        elif tree[p][0] != v[0] and b"120000" in (tree[p][0], v[0]):
            rows.append(("T", "typechange:", p))
        else:
            rows.append(("M", "modified:  ", p))
    return base, rows


def op_status(args, prefix):
    if GITDIR is None:
        raise Refused(REPO_ERR)
    base, rows = staged_rows()
    if any(a in ("-s", "--short") for a in args):
        return 0, "".join(f"{c}  {q(p)}   (obl staged)\n" for c, _, p in rows), None
    if SESSION.tip:
        head = f"obl: agent commits go to {SESSION.branch} (tip {short(SESSION.tip)})\n"
    else:
        head = (f"obl: agent commits go to {SESSION.branch} (created on the first commit, from your "
                f"HEAD at that moment, now {short(base)})\n")
    if rows:
        body = "obl: staged for the next obl commit:\n" + "".join(f"\t{w} {q(p)}\n" for _, w, p in rows)
    else:
        body = "obl: nothing staged for the next obl commit\n"
    return 0, head + body, None


def op_diff(args, prefix):
    if GITDIR is None:
        raise Refused(REPO_ERR)
    fmt, paths, cached, opts_done = [], [], False, False
    for a in args:
        if opts_done:
            paths.append(a)
        elif a == "--":
            opts_done = True
        elif a in ("--cached", "--staged"):
            cached = True
        elif a in ("--stat", "--name-only", "--name-status", "--numstat", "--shortstat", "-p", "--patch"):
            fmt.append(a)
        elif a == "--no-color":
            pass
        elif a.startswith("-"):
            raise Refused(f"diff option not allowed: {a}")
        else:
            paths.append(a)
    if not cached:
        raise Refused("only `git diff --cached/--staged` is answered by the broker; plain `git diff` "
                      "runs inside the sandbox")
    rels = [resolve(prefix, p) for p in paths]
    base = current_base()
    t1 = tree_of(base)
    t2 = build_tree(base, SESSION.staged) if SESSION.staged else t1
    cmd = ["diff-tree", "-r"] + DIFF_SAFE + (fmt or ["-p"]) + [t1.decode(), t2.decode()]
    if rels:
        cmd += ["--"] + [os.fsdecode(r) if r else "." for r in rels]
    _, out, _ = git(cmd)
    text = out.decode("utf-8", "replace")
    if len(text) > OUT_MAX:
        text = text[:OUT_MAX] + "\n[obl: diff truncated]\n"
    return 0, text, None


OPS = {"add": op_add, "commit": op_commit, "status": op_status, "diff": op_diff}


def dispatch(argv, cwd=None):
    """-> response dict. Callers hold LOCK."""
    if not argv:
        raise Refused("empty")
    sub, rest = argv[0], argv[1:]
    prefix = rel_cwd(cwd)
    if sub in OPS:
        rc, out, notice = OPS[sub](rest, prefix)
        r = {"rc": rc, "out": out, "status": "ok", "branch": SESSION.branch}
        if notice:
            r["notice"] = notice
        return r
    if sub in OP_CAP:
        raise NeedsApproval(sub, OP_CAP[sub], argv, os.fsdecode(prefix) or ".")
    raise Refused(f"option not allowed: {sub}" if sub.startswith("-")
                  else f"subcommand not handled by the broker: {sub}")


def approval_response(e):
    """Structured needs-approval reply (docs/git-broker.md, section 4)."""
    return {
        "rc": 126, "status": "needs-approval",
        "out": (f"obl: `git {e.op}` {CAP_TEXT[e.cap]}, so it needs the user's approval. Nothing was "
                f"run. Agent commits go to {SESSION.branch} via `git add` and `git commit`.\n"),
        "approval": {"version": 1, "kind": "git", "op": e.op, "capability": e.cap,
                     "argv": e.argv[:200], "cwd": e.rel_cwd, "session": SESSION.id,
                     "branch": SESSION.branch},
    }


def handle_request(argv, cwd):
    with LOCK:
        try:
            return dispatch(argv, cwd)
        except NeedsApproval as e:
            return approval_response(e)
        except Refused as e:
            return {"rc": 126, "out": f"obl broker refused: {e}\n", "status": "refused"}
        except OSError as e:
            return {"rc": 126, "out": f"obl broker refused: filesystem error "
                                      f"({os.strerror(e.errno or 0)})\n", "status": "refused"}
        except subprocess.TimeoutExpired:
            return {"rc": 126, "out": "obl broker error: git timed out\n", "status": "error"}


# ---------------------------------------------------------------- server

def same_sandbox(pid):
    """True when pid is in the obl sandbox's PID namespace (from bwrap --info-fd)."""
    if not a.sandbox_info:
        return True
    try:
        child = json.load(open(a.sandbox_info))["child-pid"]
        return os.stat(f"/proc/{pid}/ns/pid").st_ino == os.stat(f"/proc/{child}/ns/pid").st_ino
    except (OSError, ValueError, KeyError):
        return False


class H(socketserver.StreamRequestHandler):
    def handle(self):
        pid, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        argv = None
        try:
            if uid != os.getuid() or not same_sandbox(pid):
                raise Refused("caller is not a process of this obl sandbox")
            req = json.loads(self.rfile.readline(65536) or b"{}")
            if not isinstance(req, dict) or not isinstance(req.get("argv", []), list):
                raise Refused("malformed request")
            argv = [str(x) for x in req.get("argv", [])]
            cwd = req.get("cwd")
            r = handle_request(argv, cwd if isinstance(cwd, str) else None)
        except Refused as e:
            r = {"rc": 126, "out": f"obl broker refused: {e}\n", "status": "refused"}
        except Exception as e:  # malformed request
            r = {"rc": 126, "out": f"obl broker error: {type(e).__name__}\n", "status": "error"}
        with open(a.log, "a") as f:
            f.write(json.dumps({"peer_pid": pid, "uid": uid, "verdict": r["status"],
                                "argv": (argv or [])[:50], "rc": r["rc"], "branch": SESSION.branch,
                                "tip": short(SESSION.tip) if SESSION.tip else None}) + "\n")
        self.wfile.write((json.dumps(r) + "\n").encode())


class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        r, _ = super().get_request()
        return r, ("sandbox", 0)


YAMA_PATH = "/proc/sys/kernel/yama/ptrace_scope"     # tests point it elsewhere after importing; no command-line switch


def yama_ok(path=None):
    path = path or YAMA_PATH
    try:
        return int(open(path).read().strip()) >= 1
    except (OSError, ValueError):
        return False


def setup(project, session_id=None, state_dir=None, masked=None):
    """Initialise module state (also used by the unit tests). masked: the record of masked files
    (INFO-FILE.masked of obl-sandbox-run)."""
    global ROOT, ROOTFD, SESSION, STATE_DIR, MASKED_FILE
    MASKED_FILE = masked
    ROOT = os.path.realpath(project)
    if ROOTFD >= 0:
        os.close(ROOTFD)
    ROOTFD = os.open(ROOT, fdpath.DIRFLAGS)
    _tree_cache.clear()
    init_repo()
    SESSION = Session(session_id or time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    STATE_DIR = state_dir or tempfile.mkdtemp(prefix="obl-broker-")
    os.chmod(STATE_DIR, 0o700)


def main():
    global a
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", required=True)
    ap.add_argument("--project", required=True)
    ap.add_argument("--lifetime", type=float, default=60)
    ap.add_argument("--log", required=True)
    ap.add_argument("--sandbox-info", help="bwrap --info-fd output; serve only that sandbox")
    ap.add_argument("--masked", help="record of the files masked in the sandbox (default: --sandbox-info + .masked)")
    ap.add_argument("--session-id", help=argparse.SUPPRESS)   # launcher/tests only; never from a request
    ap.add_argument("--state-dir", help="private dir for temporary index files (default: new 0700 temp dir)")
    a = ap.parse_args()
    if not yama_ok():
        sys.exit("obl broker: Yama ptrace_scope is missing or < 1; refusing to run (fail closed)")
    own_state = a.state_dir is None
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # so the finally below removes STATE_DIR
    setup(a.project, a.session_id, a.state_dir, a.masked or (a.sandbox_info + ".masked" if a.sandbox_info else None))
    try:
        os.unlink(a.sock)
    except FileNotFoundError:
        pass
    old = os.umask(0o077)
    srv = S(a.sock, H)
    os.umask(old)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"broker ready (agent branch {SESSION.branch})", flush=True)
    try:
        time.sleep(a.lifetime)
    finally:
        if own_state:
            shutil.rmtree(STATE_DIR, ignore_errors=True)


if __name__ == "__main__":
    main()
