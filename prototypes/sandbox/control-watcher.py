#!/usr/bin/env python3
"""Launcher-side control-entry watcher (runs OUTSIDE the sandbox).

Moves ("quarantines", never deletes) any control entry (.git, .claude, .vscode, ...)
that appears in the project tree during an obl session, wherever it appears,
including node_modules.

Hardening:
- No path strings after the check. The tree is walked and acted on through directory
  file descriptors only: every component is opened from the project-root fd with
  O_NOFOLLOW|O_DIRECTORY, entries are lstat'ed and moved with renameat2(NOREPLACE)
  from the verified parent fd into the quarantine-dir fd. A swapped-in symlink makes
  resolution fail (ELOOP/ENOTDIR), which triggers a full resync.
- inotify watches are added via /proc/self/fd/N of an fd opened that way.
- Ignored (pinned / placeholder) entries are matched by (dev, inode) recorded before
  the sandbox starts, not by path.
- Quarantine names are short and bounded (q-<session>-<pid>-<n>); the project-relative
  path only goes to the log, quoted and escaped, so a name can't forge log lines or
  send terminal escapes.
- Permissions. The startup sweep runs BEFORE the sandbox exists and never changes a
  permission: every directory it can't scan is recorded with its identity, mode,
  owner and ctime, skipped and reported once. Later, a directory that blocks the walk
  is opened up temporarily (u+rwx, by fd), scanned and restored, only if it is owned
  by the user AND it was either not there at startup or its ctime changed since (the
  sandbox can chmod the user's own dirs, but it can't do that without changing ctime,
  and it can't reset ctime). Directories the user doesn't own are never changed; if
  such a directory is writable but not readable, the control names are probed in it
  directly.
- Every such chmod is journaled first (write-ahead, fdatasync) in .obl-restore/ next to
  the quarantine dir, and struck out when the mode is back. If the watcher dies in
  between, the final sweep or the next start puts the modes back (see "mode journal").
- A directory that turns unreadable between open and inotify_add_watch goes through the
  same policy, once. If it still can't be watched it is logged (UNWATCHED) and left to
  the periodic and final sweeps; the sandbox can't end the watcher with a chmod race.
- SIGTERM: stop at the next safe point, put every mode back, exit 0.
- End of session. The watcher holds a pidfd on the launcher (checked against getppid, so
  a launcher that died first is noticed) and one on the sandbox's PID 1, which the kernel
  signals only when every process inside is gone. As soon as the sandbox has ended it does
  the final sweep itself and exits 10 (6 if something is left). If the launcher dies, it
  first makes sure the sandbox is dead. Entries that appear after the sandbox's end are
  the user's and are never touched (see "end of session"). It has its own session, so
  killing the launcher's process group doesn't take the final sweep with it.
- Placeholder dirs the launcher created are recorded by identity in the journal and removed
  at the end, or by the next start after a crash, only if unchanged and empty.
- Links. bwrap can't mount on a symlink, so a control entry that is one is kept by path and
  target: deleted, renamed, retargeted or replaced, it is put back at once (and again in the
  final sweep). What it points to is protected by mounts, see plan_links().
- Bare repositories. Existing ones are read-only mounts (plan_links). A directory that becomes
  one during the session (HEAD and objects/ and refs/, or HEAD and commondir, judged by names)
  loses the newest of those entries to the quarantine, in the event handler and in every sweep.
- An entry that can't be moved into the quarantine dir is renamed in place, in the
  same directory and still by fd, to a non-control name (<name>.obl-quarantined-<hex>).
  If even that fails: session mode exits (the launcher then ends the sandbox and runs
  the final sweep); --sweep-only keeps going through the whole tree, names every
  failure loudly and exits 6.
- Fail closed: inotify failure, the kernel or own watch limit, too-deep trees and the
  quarantine dir inside a sandbox-writable path all exit non-zero. The launcher ends
  the sandbox when the watcher exits or its heartbeat (--heartbeat, every second)
  goes stale.
- IN_Q_OVERFLOW (or a stale watch) triggers a full sweep; a full sweep also runs every
  --sweep-interval seconds and once at the end (--sweep-only).

obl has no inotify dependency (inotify-tools, watchdog), so this is a small ctypes binding of
the kernel API.
"""
import argparse, atexit, ctypes, errno, fcntl, json, os, re, secrets, select, signal, stat
import glob, shlex, struct, subprocess, sys, threading, time

CONTROL = {os.fsencode(n) for n in (
    ".git", ".obl", ".opencode", ".agents", ".claude", ".codex", ".vscode", ".idea",
    ".zed", ".cursor", ".devcontainer", ".husky", ".envrc", ".mcp.json")}
IN_MOVED_TO, IN_CREATE, IN_DELETE_SELF, IN_MOVE_SELF = 0x80, 0x100, 0x400, 0x800
IN_MOVED_FROM, IN_DELETE = 0x40, 0x200          # only on directories that hold a kept link
IN_Q_OVERFLOW, IN_IGNORED, IN_ISDIR = 0x4000, 0x8000, 0x40000000
IN_ONLYDIR = 0x01000000
MASK = IN_CREATE | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
O_PATH = getattr(os, "O_PATH", 0o10000000)
PATHFLAGS = O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
RENAME_NOREPLACE = 1
UID = os.geteuid()


# ---- plan-links: run by the launcher before the sandbox exists -------------------------
# Secret files: the names the sandbox masks with /dev/null (broker-git.py refuses the same ones).
SECRET_NAME = re.compile(rb"\A(?:\.env|\.env\..*|.*\.pem|.*\.key|id_rsa.*|id_ed25519.*|id_ecdsa.*|id_dsa.*|\.netrc.*|_netrc|\.npmrc"
                         rb"|\.pypirc|\.git-credentials|\.htpasswd|\.pgpass|\.dockercfg|.*\.p12|.*\.pfx|.*\.jks"
                         rb"|.*\.keystore|secrets\.(?:ya?ml|json)|credentials\.json|service-account.*\.json"
                         rb"|terraform\.tfstate.*)\Z", re.S)
# .docker/config.json holds registry credentials; the name alone (config.json) is too common.
SECRET_DIR_FILES = {b".docker": {b"config.json"}}


def is_secret(parent, name):
    """Secret file by name; parent: the name of the directory it is in."""
    return bool(SECRET_NAME.match(name)) or name in SECRET_DIR_FILES.get(parent, ())


# In node_modules these are public material or templates, not the project's secrets.
TEMPLATE_NAMES = {b".env.example", b".env.sample", b".env.template", b".env.dist"}
PEM_READ_LIMIT = 16 << 20
# The parts of a git directory that make git act (hooks, config, ...) when the project root
# itself is a bare repository. Absent ones that would change git's behaviour when created are
# guarded instead.
BARE_PARTS = (b"HEAD", b"config", b"config.worktree", b"hooks", b"info", b"objects", b"refs",
              b"packed-refs", b"commondir", b"worktrees", b"modules", b"shallow")
BARE_GUARDED = (b"commondir", b"hooks", b"config.worktree")
BARE_NAMES = frozenset((b"HEAD", b"objects", b"refs", b"commondir"))
# Settings in a git config that can't name a program or a file, so a config made only of these
# needs no question to git (matched on the lower-cased key; see config_needs_git()).
BENIGN_KEY = re.compile(rb"\A(?:core\.(?:repositoryformatversion|filemode|bare|logallrefupdates|ignorecase"
                        rb"|precomposeunicode|symlinks|autocrlf|safecrlf|eol|quotepath|longpaths|untrackedcache)"
                        rb"|extensions\..+|user\.(?:name|email)|init\.defaultbranch|pull\.(?:rebase|ff)"
                        rb"|push\.(?:default|autosetupremote)|fetch\.prune|branch\..+\.(?:remote|merge|rebase)"
                        rb"|(?:remote|submodule)\..+\.(?:url|pushurl|fetch|push|tagopt|prune|prunetags|mirror|active))\Z", re.S)
CONFIG_SECTION = re.compile(rb'\A\s*\[\s*([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\\n]|\\.)*)")?\s*\](.*)\Z', re.S)
CONFIG_KEY = re.compile(rb"\A\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:=(.*))?\Z", re.S)
URL_RISKY = (b"::", b"ext", b'"', b"'", b"\\")      # a remote URL that git may hand to a program (ext::, quoting)
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "csh", "tcsh"}
WRAPPERS = {"env", "exec", "command", "nohup", "time", "nice", "xargs", "sudo", "setsid"}   # run the next word
MAX_PROTECTED = 500           # files named by one repository's configuration
MAX_SHELL_DEPTH = 3           # nested "sh -c '...'" strings


def config_needs_git(text):
    """Could this git config text set something that names a program or a file? False only when
    every setting is one of BENIGN_KEY (a remote URL that isn't "helper::address"); a line that
    isn't understood, a continued line, an include or any other key says True."""
    section = None
    for ln in text.split(b"\n"):
        ln = ln.strip()
        while ln and ln[:1] not in b"#;":
            if ln.endswith(b"\\"):
                return True
            m = CONFIG_SECTION.match(ln)
            if m:
                sec, sub, ln = m.group(1).lower(), m.group(2), m.group(3).strip()
                section = sec + (b"." + sub if sub is not None else b"")
                continue
            m = CONFIG_KEY.match(ln)
            if not m or section is None:
                return True
            key, val = section + b"." + m.group(1).lower(), m.group(2) or b""
            if not BENIGN_KEY.match(key.lower()) or (key.endswith((b"url", b"pushurl")) and any(x in val for x in URL_RISKY)):
                return True
            break
    return False


def shell_words(text):
    """The words of a shell command line; ; && || | ( ) & < > come out as words of their own, and so
    do the parentheses of $( ) and the two backticks of a command substitution (a substitution is a
    subshell). shlex is the standard library's POSIX shell lexer (punctuation_chars: python 3.6+)."""
    lex = shlex.shlex(text.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split, lex.commenters = True, ""
    out, tick = [], False
    for w in lex:
        if "`" not in w and "$(" not in w:
            out.append(w)
            continue
        for piece in re.split(r"(\$\(|`|\))", w):
            if piece == "`":
                out.append(")" if tick else "(")
                tick = not tick
            elif piece in ("$(", ")"):
                out.append("(" if piece == "$(" else ")")
            elif piece and re.search(r"[\s;&|<>]", piece):          # a quoted substitution: words of its own
                out += shell_words(piece)
            elif piece:
                out.append(piece)
    return out


ANY = "\x00"                  # in a name: "whatever directory git was started in" (GIT_PREFIX)
VAR = re.compile(r"\$\{(\w+)(?::?([-=+?])([^}]*))?\}|\$(\w+)")
ASSIGN = re.compile(r"[A-Za-z_]\w*=")
GLOB = re.compile(r"[*?\[]")
PLAIN_PATH = re.compile(r"[\w.+@~/-]+\Z")
KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "{", "}", "!", "time", "[[", "]]"}
INTERPRETERS = SHELLS | {"perl", "ruby", "node", "bun", "deno", "php", "lua", "source", "."}
# options that take a separate argument, per wrapper
WRAP_ARG = {"env": {"-u", "--unset", "-C", "--chdir"}, "nice": {"-n"}, "sudo": {"-u", "-g", "-D", "-h", "-p", "-C"},
            "xargs": {"-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-l"}}
MAX_ALTERNATIVES = 64
_any_dirs = {}


def any_dirs(base):
    """The directories of the work tree (hidden ones and node_modules left out, at most 3000): where git
    could have been started."""
    if base not in _any_dirs:
        out, stack = [base], [base]
        while stack and len(out) < 3000:
            try:
                with os.scandir(stack.pop()) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False) and not e.name.startswith(".") and e.name != "node_modules":
                            out.append(e.path)
                            stack.append(e.path)
            except OSError:
                pass
        _any_dirs[base] = out
    return _any_dirs[base]


def braces(w, n=0):
    """Brace expansion: a{b,c}d -> abd acd (nested ones too, at most MAX_ALTERNATIVES)."""
    depth, start, commas = 0, -1, []
    for i, ch in enumerate(w):
        if ch == "{":
            if depth == 0:
                start, commas = i, []
            depth += 1
        elif ch == "," and depth == 1:
            commas.append(i)
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and commas and n < 8:
                cuts = [start] + commas + [i]
                out = []
                for a, b in zip(cuts, cuts[1:]):
                    out += braces(w[:start] + w[a + 1:b] + w[i + 1:], n + 1)
                return out[:MAX_ALTERNATIVES]
    return [w]


class Reach:
    """What a configured command line may run or read, as far as it can be read without running it:
    paths    {name: strong}: candidates, the caller keeps those that exist; strong ones that don't exist
             yet are guarded too (a script the setting names, created later, would be run);
    dirs     directories to make read-only as a whole, in a "!" command (the name is a pattern or has an
             unresolved part, so a file the session creates could be the one that runs);
    warn     why something is left unprotected, or None;
    bare     a bare command is run (found in PATH)."""

    def __init__(self):
        self.paths, self.dirs, self.warn, self.bare, self.bang = {}, {}, None, False, False

    def add(self, p, strong=False):
        self.paths[p] = self.paths.get(p, False) or strong


class Reader:
    """Reads a configured command line as shell, statically (what ShellCheck's parser also does: words,
    quoting, variables, no running). Resolved: quotes, ~, $HOME, $PWD (the directory cd moved to; a
    subshell's cd ends with it), ${NAME:-default}, the user's environment, NAME=value earlier in the
    line, {a,b}, GIT_PREFIX (the work tree and every directory in it), PATH=... in front of a command.
    Not resolvable: a glob or an unresolved $name that names the program or script, eval of such a string,
    find -exec {} and xargs {}: they go to Reach.warn, and where a directory is known, it is locked."""

    def __init__(self, base, reach, bang=False, depth=0, parent=None):
        self.base, self.reach, self.bang, self.depth = base, reach, bang, depth
        self.stack = []
        self.data = parent.data if parent else False
        if parent:
            self.curs, self.vars, self.pathdirs, self.lost = list(parent.curs), dict(parent.vars), list(parent.pathdirs), parent.lost
            return
        self.curs, self.lost = [base], False
        self.vars = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "PWD"}
        self.vars["HOME"] = os.path.expanduser("~")
        self.pathdirs = []                                          # (directory, named by the value itself)
        for d in os.environ.get("PATH", "").split(":"):             # relative entries and ones in the work tree
            if not os.path.isabs(d):
                self.pathdirs += [(os.path.join(c, d or "."), False) for c in self.curs]
            elif d == base or d.startswith(base + "/"):
                self.pathdirs.append((d, False))

    # -- names
    def dirs(self):
        return self.curs + [self.base] if self.base not in self.curs else self.curs

    def value(self, m, n):
        name, op, dflt = m.group(1) or m.group(4), m.group(2), m.group(3) or ""
        if name == "PWD":
            return [self.curs[0]]
        if name == "GIT_PREFIX":
            return [ANY] + (self.subst(dflt, n + 1) if op in ("-", "=") else [""])
        if name in self.vars:
            return self.subst(dflt, n + 1) if op == "+" else [self.vars[name]]
        if op in ("-", "="):
            return self.subst(dflt, n + 1)
        return [""] if op == "+" else None                          # unresolved: stays as written

    def subst(self, s, n=0):
        parts, pos = [""], 0
        for m in VAR.finditer(s):
            opts = self.value(m, n) if n < 6 else None
            parts = [p + s[pos:m.start()] + o for p in parts for o in (opts or [m.group(0)])][:MAX_ALTERNATIVES]
            pos = m.end()
        return [p + s[pos:] for p in parts]

    def expand(self, w):
        out = [a[:1] + a[1:].replace(ANY, "$GIT_PREFIX") if a.startswith(ANY) else a.replace(ANY, "$GIT_PREFIX")
               for b in braces(w) for a in self.subst(b)]
        out = [os.path.expanduser(a) if a.startswith("~") and "\x00" not in a else a for a in out]
        return list(dict.fromkeys(out))[:MAX_ALTERNATIVES]

    def places(self, a, strong=False):
        """[(path, strong)] for a static name: relative ones are looked up in the current directory and
        in the work tree."""
        if a.startswith(ANY):
            rest = a[1:].lstrip("/")
            return [(os.path.join(d, rest), False) for d in any_dirs(self.base)]
        if os.path.isabs(a):
            return [(a, strong)]
        return [(os.path.join(d, a), strong and d in self.curs) for d in self.dirs()]

    def unsure(self, why):
        self.reach.warn = self.reach.warn or why

    def strong(self, a, kind, whole):
        """Must a missing file of this name be guarded? Only for what is clearly a program or script
        path; not for every value that has a "/" (branch names, refs/heads/main)."""
        if kind == "arg" or not whole or "/" not in a or ANY in a or not PLAIN_PATH.match(a):
            return False
        if self.bang or "." in os.path.basename(a) or a.startswith(("./", "../")):
            return True
        return os.path.isdir(os.path.dirname(self.places(a)[0][0]))

    # -- words
    def one(self, a, kind, whole=True):
        """One alternative of a word; kind: cmd (the program), exec (a script or other thing it runs), arg."""
        if kind == "cmd" and a == "{}":
            return self.unsure("it runs a file chosen at run time (find -exec or xargs)")
        dynamic = "$" in a or "`" in a or (kind != "arg" and GLOB.search(a) is not None and a not in ("[", "[[", "]", "]]"))
        if not dynamic:
            if not a or (ANY in a and kind == "arg"):               # (every directory would be named)
                return
            if a.startswith(ANY) and kind != "arg":
                self.unsure("it runs a file relative to the directory git is started in")
            if kind == "cmd" and "/" not in a and not a.startswith("~"):
                self.reach.bare = True
                for d, explicit in self.pathdirs:
                    self.reach.add(os.path.join(d, a), explicit and d.startswith(self.base))
            else:
                for p, s in self.places(a, self.strong(a, kind, whole)):
                    self.reach.add(p, s)
            return
        if kind == "arg":
            return
        pattern = "$" not in a and "`" not in a and not a.startswith(ANY)
        idx = min((a.index(c) for c in "$`*?[" if c in a), default=0)
        pre = a[:idx]
        matches = lambda: [g for d in self.dirs() for g in glob.glob(os.path.join(d, a))[:200]] if pattern else []
        if "/" in pre and not pre.startswith(ANY):                  # the directory is known: all of it is locked
            if self.bang or not pattern or kind == "exec" or not self.data:   # (a data value such as images/*:
                for p, _ in self.places(pre[:pre.rindex("/") + 1]):          # only the executable files it matches count)
                    self.reach.dirs[p] = True
                for g in matches():
                    self.reach.add(g)
            else:
                for g in matches():
                    if os.path.isfile(g) and os.access(g, os.X_OK):
                        self.reach.add(g)
        elif kind == "cmd" and pattern:
            self.reach.bare = True                                  # a pattern in command position names no file of the work tree
        else:
            for g in matches():
                self.reach.add(g)
            self.unsure("it runs a program or script whose name is only known at run time")

    def word(self, w, kind):
        for a in self.expand(w):
            at = a.find("=")
            if at > 0 and re.search(r"\s", a[at + 1:]):             # --opt="cmd args": a command line of its own
                self.sub(a[at + 1:])
            self.one(a, kind)
            for part in re.split(r"[=:,]", a):
                if part and part != a and not re.search(r"\s", part):
                    self.one(part, "arg", whole=False)

    def sub(self, text):
        """A string that is a command line of its own (sh -c, eval, env -S, --opt="cmd args")."""
        if self.depth >= MAX_SHELL_DEPTH:
            return self.unsure("it nests shell commands deeper than " + str(MAX_SHELL_DEPTH))
        Reader(self.base, self.reach, True, self.depth + 1, self).run(text)

    def run(self, text, top=False):
        text = text.lstrip()
        if top:
            self.bang = self.reach.bang = text.startswith("!")
            text = text[1:] if self.bang else text
            if "$(" in text or "`" in text:
                # A command substitution's output is only known at run time. The usual one names the work
                # tree ($(git rev-parse --show-toplevel)), so the value is also read with each substitution
                # replaced by the work tree; whatever it really prints, the user is told.
                self.unsure("it uses the output of a command (a $(...) or backtick substitution) as a path")
                flat, mark = text, "\x00"                               # (the work tree is put in at the end, so a
                for _ in range(32):                                      #  path that itself holds "$(" can't loop)
                    nxt = re.sub(r"\$\([^()]*\)|`[^`]*`", mark, flat)
                    if nxt == flat:
                        break
                    flat = nxt
                if flat != text:
                    Reader(self.base, self.reach, self.bang, self.depth, self).run(flat.replace(mark, self.base))
        try:
            words = shell_words(text)
        except ValueError:                        # unbalanced quote: the whole value, and its words
            words = [text] + text.split()
        n, i = len(words), 0
        first, wrapped, wrap, script, finding, fdirs, fopts = True, False, "", False, False, [], False
        while i < n:
            w = words[i]
            i += 1
            if not w.strip("();&|<>$"):           # separator, redirection, or the $ of $( )
                for ch in w:
                    if ch == "(":
                        self.stack.append((list(self.curs), dict(self.vars), list(self.pathdirs), self.lost))
                    elif ch == ")" and self.stack:
                        self.curs, self.vars, self.pathdirs, self.lost = self.stack.pop()
                if set(w) & set(";&|()"):
                    first, wrapped, script, finding = True, False, False, False
                continue
            if first and w in KEYWORDS:
                continue
            if wrapped and w.startswith("-") and len(w) > 1:                 # options of env, xargs, ...
                if wrap == "env" and w in ("-S", "--split-string") and i < n:
                    self.sub(words[i])
                    i += 1
                elif wrap == "env" and w.startswith("-S"):
                    self.sub(w[2:])
                elif w in WRAP_ARG.get(wrap, ()) and i < n:
                    i += 1
                continue
            if first and os.path.basename(w) in WRAPPERS:
                wrapped, wrap = True, os.path.basename(w)
                continue
            wrapped = False
            if first and ASSIGN.match(w):                                    # NAME=value before a command
                name, val = w.split("=", 1)
                alts = self.expand(val)
                if alts:
                    self.vars[name] = alts[0]
                for a in alts:
                    if re.search(r"\s", a):
                        self.sub(a)
                    elif name == "PATH":
                        ents = []
                        for d in a.split(":"):
                            for p, _ in ([(d, 0)] if os.path.isabs(d) else self.places(d or ".")):
                                self.reach.add(p)
                                ents.append((p, True))
                        self.pathdirs = ents + [x for x in self.pathdirs if x not in ents]
                    elif "$" not in a:
                        for part in re.split(r"[=:]", a):
                            if part:
                                self.one(part, "arg", whole=False)
                continue
            if first and w in ("cd", "pushd"):
                while i < n and words[i].startswith("-") and len(words[i]) > 1:
                    i += 1
                if i < n and words[i].strip("();&|<>$"):
                    new = []
                    for a in self.expand(words[i]):
                        if "$" in a or "`" in a or GLOB.search(a) or ANY in a:
                            self.lost = True
                        if "$" in a or "`" in a or GLOB.search(a):
                            continue
                        new += [p for p, _ in self.places(a) if os.path.isdir(p) and p not in new]
                    for p in new:
                        self.reach.add(p)
                    self.curs = new or self.curs
                    i += 1
                first = False
                continue
            name = os.path.basename(w)
            if first and name == "find":
                finding, fdirs, fopts = True, [], False
            elif finding and not first:
                if w in ("-exec", "-execdir", "-ok", "-okdir"):
                    nxt = words[i] if i < n else ""
                    if nxt == "{}" or "$" in nxt:                   # runs what find found: it can't be told
                        self.unsure("it runs a file chosen at run time (find -exec or xargs)")
                        for p in fdirs:
                            self.reach.dirs[p] = True
                    first = True
                    continue
                if w.startswith("-"):
                    fopts = True
                elif not fopts:
                    fdirs += [p for a in self.expand(w) if "$" not in a for p, _ in self.places(a)]
            if first and self.lost and "/" in w and not os.path.isabs(w):
                self.unsure("it runs a file relative to a directory that is only known at run time")
            if first and (name in SHELLS or w == "eval"):
                j = i
                while j < n and words[j].strip("();&|<>$"):
                    j += 1
                args, dashc = words[i:j], False
                if w == "eval":
                    self.sub(" ".join(args))
                    args = []
                else:
                    for k, x in enumerate(args[:-1]):
                        if x.startswith("-") and not x.startswith("--") and "c" in x:
                            self.sub(args[k + 1])
                            args, dashc = args[:k] + args[k + 2:], True
                            break
                self.word(w, "cmd")
                for x in [x for x in args if not x.startswith("-")]:
                    self.word(x, "arg" if dashc else "exec")
                    dashc = True
                i, first = j, False
                continue
            kind = "cmd" if first else "exec" if script and not w.startswith("-") else "arg"
            self.word(w, kind)
            if first and (name in INTERPRETERS or re.match(r"python[0-9.]*\Z", name)):
                script = True
            elif kind == "exec":
                script = False
            first = False


# Settings whose value is data (a file or pattern git reads), never a command line: a pattern there
# (core.excludesFile = images/*) doesn't lock its directory. Every other setting is treated as one
# that may run its value, so a pattern in command position locks the directory it names.
DATA_KEY = re.compile(r"\A(?:core\.(?:excludesfile|attributesfile|worktree)|commit\.template|blame\.ignorerevsfile"
                      r"|init\.templatedir|safe\.directory|gpg\.ssh\.allowedsignersfile|user\..+|color\..+"
                      r"|(?:remote|submodule)\..+\.(?:url|pushurl|fetch|push|path|branch)|branch\..+)\Z")


def named_paths(text, base, key=""):
    """What a git setting's value (read as a shell command line, see Reader) may run or read: a Reach."""
    reach = Reach()
    r = Reader(base, reach)
    r.data = bool(DATA_KEY.match(key.lower()))
    r.run(text, top=True)
    return reach


def is_bare_layout(names, kind):
    """git's is_git_directory(): HEAD and objects/ and refs/, or HEAD and commondir. names:
    entry names of one directory; kind(name) -> "file" | "dir" | None, looked up only when the
    names are all there."""
    if b"HEAD" not in names or kind(b"HEAD") != "file":
        return False
    if b"commondir" in names and kind(b"commondir") == "file":
        return True
    return b"objects" in names and b"refs" in names and kind(b"objects") == "dir" and kind(b"refs") == "dir"


def has_private_key(path):
    """A PEM file that holds a private key (certificate bundles don't). Unreadable or huge:
    yes, so it is masked."""
    try:
        with open(path, "rb") as f:
            tail, total = b"", 0
            while total < PEM_READ_LIMIT:
                b = f.read(1 << 20)
                if not b:
                    return False
                total += len(b)
                if b"PRIVATE KEY" in tail + b:
                    return True
                tail = b[-16:]
    except OSError:
        return True
    return True


def scan(root):
    """The one walk over the project tree, no depth limit, never into a .git directory.
    Returns (entries, bares, masks, covers, root_bare):
      entries    control entries (names in CONTROL, not looked into any deeper), bare repositories
                 and, if the root is one, its parts
      bares      the bare repositories among them
      masks      {path: (dev, ino)} of the files to hide: secret names, and where a symlink with a
                 secret name leads inside the project
      covers     directories that can't be read or searched: the sandbox covers them with an empty
                 one, so the session can't chmod its way in
      root_bare  the project root is a bare repository
    """
    entries, bares, masks, covers, root_bare = [], set(), {}, [], False
    stack = [(root, False, False)]               # path, below node_modules, inside a control directory

    def mask(path):
        try:
            st = os.stat(path)
        except OSError:
            return
        if stat.S_ISREG(st.st_mode):
            masks[path] = (st.st_dev, st.st_ino)
        elif stat.S_ISDIR(st.st_mode):
            covers.append(path)

    while stack:
        path, in_nm, in_ctl = stack.pop()
        try:
            if not os.access(path, os.R_OK | os.X_OK):
                raise PermissionError(errno.EACCES, "not readable or searchable")
            with os.scandir(path) as it:
                ents = {e.name: e for e in it}
        except OSError:
            if path != root and not in_ctl:      # a control directory is read-only in the sandbox anyway
                covers.append(path)
            continue

        def kind(n, ents=ents):
            try:
                return "dir" if ents[n].is_dir() else "file" if ents[n].is_file() else None
            except OSError:
                return None

        skip = set()
        if not in_ctl and b"HEAD" in ents and is_bare_layout(ents, kind):
            if path == root:
                root_bare = True
                skip = {n for n in BARE_PARTS if n in ents}
                entries += [path + b"/" + n for n in sorted(skip)]
            else:
                entries.append(path)
                bares.add(path)
                continue                         # branch names can look like keys
        for n, e in ents.items():
            if n in skip:
                continue
            p = path + b"/" + n
            try:
                is_dir, is_link = e.is_dir(follow_symlinks=False), e.is_symlink()
            except OSError:
                continue
            if not in_ctl and n in CONTROL:
                entries.append(p)
                if is_dir and n != b".git":
                    stack.append((p, in_nm, True))
                continue
            if is_dir:
                stack.append((p, in_nm or n == b"node_modules", in_ctl))
            elif not is_secret(path.rpartition(b"/")[2], n):
                continue
            elif in_nm and (n in TEMPLATE_NAMES or n.endswith((b".pem", b".key"))):
                continue
            elif n.endswith(b".pem") and not has_private_key(p):
                continue
            elif is_link:
                t = os.path.realpath(p)
                if t.startswith(root + b"/"):
                    mask(t)
            elif e.is_file(follow_symlinks=False):
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                masks[p] = (st.st_dev, st.st_ino)
    return entries, bares, masks, covers, root_bare


def plan_links(args):
    """control-watcher.py plan-links [--masked-out FILE] [--notes-out FILE] PROJECT [RW_DIR...]

    Scans the project (see scan()), then works out where the control entries lead that are only
    pointers (symlinks, .git files, hooks, included configs). Prints NUL-separated KIND PATH pairs,
    ending with "end":
      pin     bind onto itself, writable: can't be renamed, so the way to a target stays
      ro      bind onto itself read-only: control entries, and targets the sandbox could write otherwise
      absent  first missing part of a target: read-only placeholder
      link    symlink on the way, inside the project: the watcher keeps it
      guard   path at which the watcher allows nothing but what is there now
      mask    secret file: bind /dev/null over it
      cover   directory nobody can read: bind an empty one of mode 0000 over it
    --notes-out FILE gets the notes printed to stderr (one per line), for the launcher's interface.
    --masked-out FILE gets the "dev ino" of every masked file, for broker-git.py.

    Every repository in the tree (.git directories and files, bare ones, the root if bare) has its
    config asked from git itself: core.hooksPath and the files named by include.path and
    includeIf.*.path are protected too, relative to the work tree (hooks) or to the file that names
    them (includes), and so are the targets of symlinks inside a hooks directory. The same goes
    for every existing regular file named by ANY setting (no list of keys): all values are read as
    shell command lines (named_paths()), in the repository's own config, its includes and the system
    and global ones. A directory a value names stays writable, only the way to it is protected. At
    most MAX_PROTECTED files per repository. Not seen: a path built at run time, or a program a
    protected script calls in turn.
    Same idea as srt's resolveSymlinkedDenyPath (mount on the target, never on the link, pin the
    ancestors); Codex refuses to start instead. Targets outside the writable dirs need nothing:
    they aren't mounted, or read-only. Only lstat/readlink by path: nothing hostile runs yet."""
    masked_out = notes_out = None
    while args[:1] in ([b"--masked-out"], [b"--notes-out"]):
        if args[0] == b"--masked-out":
            masked_out = os.fsdecode(args[1])
        else:
            notes_out = os.fsdecode(args[1])
        args = args[2:]
    areas = [os.path.normpath(x) for x in args]
    root = areas[0]
    entries, bares, masks, covers, root_bare = scan(root)
    real = {p for p in entries if not os.path.islink(p)}   # bound read-only as they are
    ctl = {p for p in real if p.rpartition(b"/")[2] in CONTROL}   # .git and the like: nothing on the way to them needs a mount
    out = {}

    def inside(p, tops):
        while p not in tops:
            if p == b"/":
                return None
            p = os.path.dirname(p)
        return p

    def show(p):
        return json.dumps(os.fsdecode(p))                  # quoted, everything unusual escaped

    notes = []

    def note(msg):
        if msg not in notes:
            notes.append(msg)
            print("obl: note: " + msg, file=sys.stderr)

    def walk(path):
        """Resolve like the kernel. (exists|absent|loop, path, directories passed, links passed)"""
        todo, cur, dirs, links = path.split(b"/"), b"/", [], []
        while todo:
            c = todo.pop(0)
            if c == b"..":
                cur = os.path.dirname(cur)
            if c in (b"", b".", b".."):
                continue
            p = os.path.join(cur, c)
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                return "absent", p, dirs, links
            except OSError:                                # below a file, or a locked directory
                return "exists", cur, dirs, links
            if stat.S_ISLNK(st.st_mode):
                links.append(p)
                if len(links) > 40:                        # MAXSYMLINKS
                    return "loop", p, dirs, links
                t = os.readlink(p)
                todo = t.split(b"/") + todo
                cur = b"/" if t.startswith(b"/") else cur
            else:
                cur = p
                dirs.append(p)
        return "exists", cur, dirs, links

    def protect(path, what, pin=True, guard_absent=False, ro=True):
        """ro=False: a directory that only has to stay where it is (the way to it is protected
        like the way to a file; it and what is in it stays writable)."""
        state, p, dirs, links = walk(path)
        safe = inside(p, ctl) is not None
        if safe and not links:
            return p
        for ln in links:
            if inside(ln, areas) == root and not inside(ln, real):
                out["link", ln] = 1
            elif inside(ln, areas) and not inside(ln, real):
                note(f"{show(ln)}, on the way to {show(what)}, is in a writable directory outside the project; it isn't watched")
        if state != "loop" and inside(p, areas) and not safe and ro:
            if state == "absent" and not os.access(os.path.dirname(p), os.W_OK | os.X_OK):
                state, p = "exists", os.path.dirname(p)    # no placeholder possible: its parent
            if state == "exists":
                out["ro", p] = 1
                if p in areas:
                    note(f"{show(what)} leads to {show(p)} as a whole, so all of that is read-only in this session")
            elif guard_absent and inside(p, areas) == root:
                out["guard", p] = 1                        # nothing is mounted: a missing include is no directory
            elif not (os.path.dirname(p) == root and p.rpartition(b"/")[2] in CONTROL - {b".envrc", b".mcp.json"}):
                out["absent", p] = 1                       # else the launcher's own placeholder
            if not pin and p != root and inside(p, areas) == root:
                out["guard", p] = 1
        for d in dirs if pin else []:
            if d != p and d not in areas and inside(d, areas) and not inside(d, real):
                out["pin", d] = 1
        return p

    def first_line(path, prefix=b""):
        try:
            with open(path, "rb") as f:
                b = f.read(8192)
        except OSError:
            return None
        return b[len(prefix):].rstrip(b"\r\n") if b.startswith(prefix) else None

    def needs_git(path):
        """Could this config file set something that names a program or a file? (see config_needs_git)"""
        try:
            with open(path, "rb") as f:
                return config_needs_git(f.read(1 << 20))
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def git_config(pre, files=()):
        """[(origin, key, value)] of every setting, as git itself lists them (git config --list, includes
        expanded); the environment is cleaned of GIT_* so nothing redirects it."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        cmd = ["git", *pre, "config", *files, "--show-origin", "-z", "--list"]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               env=env, cwd="/", timeout=20)
        except (OSError, subprocess.SubprocessError):
            note("git could not be run to read a repository's config; its hooks path, includes and programs aren't looked at")
            return []
        if r.returncode not in (0, 1):
            note(f"git could not read a repository's config (rc {r.returncode}); its hooks path, includes and programs aren't looked at")
        t = r.stdout.split(b"\0")
        res = []
        for i in range(0, len(t) - 1, 2):
            key, _, val = t[i + 1].partition(b"\n")
            res.append((t[i], key.lower(), val))
        return res

    glob = []

    def relative_path():
        """Does the user's PATH have an entry that is a directory relative to wherever git runs?"""
        return any(not os.path.isabs(d) for d in os.environ.get("PATH", "").split(":"))

    def global_settings():
        """None when the user's own git config (system, global, what they include) sets nothing that
        names a program or a file; else its settings, asked from git once."""
        if not glob:
            home = os.path.expanduser("~")
            xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
            files = [os.path.join(home, ".gitconfig"), os.path.join(xdg, "git", "config"), "/etc/gitconfig"]
            glob.append(git_config([]) if any(map(needs_git, files)) else None)
        return glob[0]

    def repo(gitdir, wt, pin):
        """Hooks, includes and the files named by any setting in the config of one repository, and the
        hook symlinks. gitdir: where its config is asked from; wt: its work tree (None: bare)."""
        common = first_line(os.path.join(gitdir, b"commondir"))
        cdir = protect(os.path.join(gitdir, common), gitdir) if common else gitdir
        cfgs = [os.path.join(d, n) for d in {gitdir, cdir} for n in (b"config", b"config.worktree")]
        if any(map(needs_git, cfgs)):
            found = git_config(["--git-dir=" + os.fsdecode(gitdir)])
        else:
            found = global_settings() or []           # nothing set here: only the user's own config applies
        base = wt or gitdir
        hooks = [os.path.join(cdir, b"hooks")] if os.path.lexists(os.path.join(cdir, b"hooks")) else []
        seen, work, n, kept, kdirs, looked, capped, locked = set(), list(found), 0, set(), set(), set(), False, set()
        while work:
            origin, key, val = work.pop()
            if key == b"core.hookspath":
                hooks.append(os.path.join(base, os.path.expanduser(val)))
            elif key == b"include.path" or (key.startswith(b"includeif.") and key.endswith(b".path")):
                if not val or not origin.startswith(b"file:"):
                    continue
                inc = os.path.join(os.path.dirname(origin[5:]), os.path.expanduser(val))
                protect(inc, b"an included config file", guard_absent=True)
                if inc not in seen and n < 100 and os.path.isfile(inc):
                    # git doesn't follow every include (a condition that doesn't hold now may later):
                    # what such a file includes or sets is protected just the same
                    seen.add(inc)
                    n += 1
                    work += git_config([], ["--file", os.fsdecode(inc)])
            elif val and (key, val) not in looked and not (key.startswith(b"alias.") and not val.lstrip().startswith(b"!")):
                looked.add((key, val))
                r = named_paths(os.fsdecode(val), os.fsdecode(base), os.fsdecode(key))
                where = f"{os.fsdecode(key)} ({show(origin[5:] if origin.startswith(b'file:') else origin)})"
                if r.warn:
                    note(f"can't tell which project files the git setting {where} runs ({r.warn}); they are not protected during this session")
                if r.bang and r.bare and relative_path():
                    note("your PATH has a relative entry (\".\" or empty), so a bare command in a git alias may run a file of the project; "
                         "those are protected where they can be told, but not new ones")
                for cand, strong in r.paths.items():
                    cand = os.fsencode(cand)
                    if cand in kept:
                        continue
                    if os.path.isfile(cand):
                        if len(kept) >= MAX_PROTECTED:
                            capped = True
                            continue
                        kept.add(cand)
                        p = protect(cand, b"a file named in a git config", pin=True)
                        if ("ro", p) in out:
                            real.add(p)
                    elif os.path.isdir(cand) and cand not in kdirs:
                        kdirs.add(cand)
                        protect(cand, b"a directory named in a git config", ro=False)
                    elif strong and not os.path.lexists(cand):         # named as a program, not there yet: it can't be created
                        kept.add(cand)
                        protect(cand, b"a program named in a git config", guard_absent=True)
                    elif os.path.islink(cand):
                        kept.add(cand)
                        protect(cand, b"a symlink named in a git config")
                for d in r.dirs:                                       # a pattern or an unresolved name: the whole directory
                    d = os.fsencode(os.path.normpath(d))
                    if d in locked:
                        continue
                    locked.add(d)
                    if d == root or root.startswith(d + b"/") or d == base or base.startswith(d + b"/"):
                        if inside(d, areas):
                            note(f"can't tell which project files the git setting {where} runs (a pattern in the work tree's top directory); "
                                 "they are not protected during this session")
                    elif os.path.isdir(d):
                        p = protect(d, b"a directory a git config runs files from", pin=True)
                        if ("ro", p) in out:
                            real.add(p)
                    elif not os.path.lexists(d):
                        protect(d, b"a directory a git config runs files from", guard_absent=True)
        if capped:
            note(f"the configuration of {show(gitdir)} names more than {MAX_PROTECTED} files; the others aren't protected")
        for h in hooks:
            hd = protect(h, b"core.hooksPath", pin=pin)
            if ("ro", hd) in out:
                real.add(hd)
            try:
                with os.scandir(hd) as it:
                    links = [os.path.join(hd, e.name) for e in it if e.is_symlink()]
            except OSError:
                continue
            for ln in links:
                protect(ln, b"a symlink in a hooks directory")

    done = set()
    for e in sorted(entries):
        name = e.rpartition(b"/")[2]
        end = protect(e, e) if e not in real else e
        gitdir, wt = end, os.path.dirname(e)
        if name == b".git":
            if os.path.isfile(end):
                # gitrepository-layout(5): "gitdir: PATH", and in there "commondir" for a worktree
                to = first_line(end, b"gitdir: ")
                if not to:
                    continue
                gitdir = protect(os.path.join(os.path.dirname(e), to), e)
            elif not os.path.isdir(end):
                continue
        elif e in bares:
            wt = None
        else:
            continue
        if (gitdir, wt) not in done:
            done.add((gitdir, wt))
            repo(gitdir, wt, pin=(e != root + b"/.git" and e != root))
    if root_bare:
        for n in BARE_GUARDED:
            if root + b"/" + n not in real:
                out["guard", root + b"/" + n] = 1
        if (root, None) not in done:
            repo(root, None, pin=False)
    order = ["pin", "ro", "absent", "link", "guard", "mask", "cover"]
    for p in sorted(real):
        out["ro", p] = 1
    for p in masks:
        out["mask", p] = 1
    for p in covers:
        out["cover", p] = 1
    if notes_out:                                  # the launcher shows these in the interface
        with open(notes_out, "w") as f:
            f.write("".join(line.replace("\n", " ") + "\n" for line in notes))
    if masked_out:
        with open(masked_out, "w") as f:
            f.write("".join(f"{d} {i}\n" for d, i in sorted(set(masks.values()))))
    for kind, p in sorted(out, key=lambda x: (order.index(x[0]), x[1])):   # parents first
        sys.stdout.buffer.write(kind.encode() + b"\0" + p + b"\0")
    sys.stdout.buffer.write(b"end\0\0")


if sys.argv[1:2] == ["plan-links"]:
    plan_links([os.fsencode(x) for x in sys.argv[2:]])
    sys.exit(0)


ap = argparse.ArgumentParser()
ap.add_argument("--root", required=True)
ap.add_argument("--quarantine", required=True)
ap.add_argument("--session", required=True, help="short id; quarantine names are q-<session>-...")
ap.add_argument("--ignore", required=True, help="file with NUL-separated absolute paths")
ap.add_argument("--ignore-ino", required=True,
                help="session mode: write the (dev, inode) of each ignored entry here before the "
                     "sandbox starts; --sweep-only: read it")
ap.add_argument("--links", help="session mode: file with the link and guard pairs of plan-links; they are "
                                "recorded next to --ignore-ino, where --sweep-only reads them")
ap.add_argument("--locked", help="session mode: record of directories that could not be scanned "
                                 "before the sandbox started; --sweep-only: read it")
ap.add_argument("--forbid", action="append", default=[], help="sandbox-writable path; quarantine must be outside")
ap.add_argument("--log", required=True)
ap.add_argument("--heartbeat")
ap.add_argument("--lifetime", type=float, default=86400, help="hard stop (runaway guard)")
ap.add_argument("--sweep-interval", type=float, default=5)
ap.add_argument("--max-watches", type=int, default=200000)
ap.add_argument("--max-depth", type=int, default=400)
ap.add_argument("--sweep-only", action="store_true")
ap.add_argument("--launcher-pid", type=int, help="end the session when this parent process dies")
ap.add_argument("--sandbox-status", help="bwrap --json-status-fd output; flock'ed while bwrap can still start")
ap.add_argument("--ended-file", help="time (ns) at which the sandbox was seen dead; written once")
ap.add_argument("--placeholders", help="file with NUL-separated paths the launcher created")
ap.add_argument("--recover-only", action="store_true",
                help="only put back modes a dead watcher left behind, then exit")
a = ap.parse_args()
if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", a.session):
    sys.exit("control-watcher: bad --session")
SESSION = a.session.encode()
LOCKED_FILE = a.locked or (a.ignore_ino + ".locked")
LINKS_FILE = a.ignore_ino + ".links"


def esc(x):
    """One-line, unambiguous rendering of a name: control chars, line separators,
    backslashes, quotes and undecodable bytes are escaped."""
    s = x.decode("utf-8", "surrogateescape") if isinstance(x, bytes) else str(x)
    out = []
    for c in s:
        o = ord(c)
        if 0xDC80 <= o <= 0xDCFF:
            out.append("\\x%02x" % (o - 0xDC00))
        elif c == "\\":
            out.append("\\\\")
        elif c == '"':
            out.append("\\x22")
        elif not c.isprintable():
            out.append("\\x%02x" % o if o < 0x100 else "\\u%04x" % o if o < 0x10000 else "\\U%08x" % o)
        else:
            out.append(c)
    return "".join(out)


def q(x):
    """Quoted, escaped name for log and terminal lines."""
    return '"' + esc(x) + '"'


def line(msg):
    """Final guard for a log/stderr line: nothing non-printable gets through."""
    return "".join(c if c.isprintable() else "\\x%02x" % (ord(c) & 0xFF) for c in msg)


def log(msg):
    with open(a.log, "ab") as f:
        f.write(line(msg).encode("utf-8", "backslashreplace") + b"\n")


def say(msg):
    try:
        print(line(msg), file=sys.stderr, flush=True)
    except OSError:
        pass                                               # the terminal may be gone with the launcher


def die(msg, code=3):
    log("FATAL " + msg)
    say("obl: control watcher: " + msg)
    sys.exit(code)


ROOT = os.path.realpath(a.root)
Q = os.path.realpath(a.quarantine)
for f in [ROOT] + [os.path.realpath(x) for x in a.forbid]:
    if Q == f or Q.startswith(f.rstrip("/") + "/"):
        die(f"quarantine dir {esc(Q)} is inside a sandbox-writable path {esc(f)}; refusing")
# Where the mode journal lives: shared by all sessions whose quarantine dirs are siblings
# (production: .../quarantine/<session>), so the next start finds a dead session's journal.
# The second place is only used when the parent of the quarantine dir isn't writable.
STATE_DIRS = [os.path.join(os.path.dirname(Q), ".obl-restore"), os.path.join(Q, ".obl-restore")]
for s in STATE_DIRS:
    for f in [ROOT] + [os.path.realpath(x) for x in a.forbid]:
        if s == f or s.startswith(f.rstrip("/") + "/"):
            die(f"state dir {esc(s)} is inside a sandbox-writable path {esc(f)}; refusing")
try:
    rootfd = os.open(ROOT, DIRFLAGS)
    os.makedirs(Q, mode=0o700, exist_ok=True)
    qfd = os.open(Q, DIRFLAGS)
except OSError as e:
    die(f"cannot open root or quarantine: {esc(str(e))}")


def full(rel):
    return ROOT + "/" + os.fsdecode(rel) if rel else ROOT


# ---- identities recorded before the sandbox starts ---------------------------------
# IGNORE: pinned / placeholder entries (by identity, so renaming a parent and planting
#         a new entry at the old path doesn't inherit the exemption).
# LOCKED: directories the startup sweep could not scan: (dev, ino) -> (ctime_ns, mode, uid).
# LINKS:  symlinks to keep: project-relative path -> target. By path, not identity: the sandbox
#         can move or hard-link one to another control name, where the same target means
#         something else. The launcher pins their parents, so the path stays the right one.
# GUARD:  paths (core.hooksPath) where only ignored identities may be. ABOVE: parents of both,
#         which must not become symlinks.
IGNORE = set()
LOCKED = {}
LINKS = {}
GUARD = set()
recording = not a.sweep_only          # True only during the startup sweep (no sandbox yet)
if a.sweep_only:
    for ln in open(a.ignore_ino):
        if ln.strip():
            d, i = ln.split()
            IGNORE.add((int(d), int(i)))
    try:
        for ln in open(LOCKED_FILE):
            if ln.strip():
                d, i, c, m, u = (int(x) for x in ln.split())
                LOCKED[(d, i)] = (c, m, u)
    except FileNotFoundError:
        pass
    try:
        rec = json.load(open(LINKS_FILE))
        LINKS = {os.fsencode(k): os.fsencode(v) for k, v in rec["links"].items()}
        GUARD = {os.fsencode(k) for k in rec["guard"]}
    except FileNotFoundError:
        pass
else:
    if a.links:
        it = iter(open(a.links, "rb").read().split(b"\0"))
        for kind, p in zip(it, it):
            rel = os.path.relpath(p, os.fsencode(ROOT))
            if kind == b"link":
                LINKS[rel] = os.readlink(p)                # sandbox not started yet
            else:
                GUARD.add(rel)
    for p in open(a.ignore, "rb").read().split(b"\0"):
        if p:
            try:
                st = os.lstat(p)                         # sandbox not started yet
                IGNORE.add((st.st_dev, st.st_ino))
            except FileNotFoundError:
                pass
HELD = {}                              # directory -> names of the links it holds
for rel in LINKS:
    HELD.setdefault(rel.rpartition(b"/")[0], []).append(rel.rpartition(b"/")[2])
ABOVE = {rel[:m.start()] for rel in GUARD.union(LINKS) for m in re.finditer(b"/", rel)}


def save_records():
    with open(LINKS_FILE, "w") as f:
        json.dump({"links": {os.fsdecode(k): os.fsdecode(v) for k, v in LINKS.items()},
                   "guard": [os.fsdecode(k) for k in GUARD]}, f)
    with open(a.ignore_ino, "w") as f:
        f.write("".join(f"{d} {i}\n" for d, i in sorted(IGNORE)))
    with open(LOCKED_FILE, "w") as f:
        f.write("".join(f"{d} {i} {c} {m} {u}\n" for (d, i), (c, m, u) in sorted(LOCKED.items())))


def ignored(st):
    return (st.st_dev, st.st_ino) in IGNORE


libc = ctypes.CDLL(None, use_errno=True)
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
count = 0          # moved into the quarantine dir by this process
inplace = 0        # renamed in place
failures = []      # (rel, reason): still in the project
reported = set()   # identities already reported as skipped
RESTORE = {}       # dir fd -> (key, orig, opened) to put back when the fd is closed, or None
stopping = False   # set by SIGTERM; checked between entries


class Skip(Exception):
    """A directory that must be left alone (not scanned, permissions untouched)."""


class JournalError(Exception):
    """The mode journal can't be written. Not an OSError, so no caller mistakes it for a
    directory that went away: the session ends (fail closed), nothing is chmodded."""


def on_stop(_sig, _frame):
    global stopping
    stopping = True


signal.signal(signal.SIGTERM, on_stop)
signal.signal(signal.SIGHUP, signal.SIG_IGN)               # a closed terminal ends the launcher, and we follow it


# ---- end of session -----------------------------------------------------------------
class SessionOver(BaseException):
    """The launcher or the sandbox is gone: stop live work, go to the final sweep. Not an
    Exception, so no per-event handler swallows it."""


ended_ns = 0       # when the sandbox was seen dead; a control entry with a later ctime is the user's
launcher_fd = -1   # pidfd, or -2 if it was already gone
sandbox_fd = -1    # pidfd of the sandbox's PID 1, or -2 if it was already gone
KNOWN = set()      # (dev, ino) of every directory seen while the session was running
OURS = set()       # what we chmodded ourselves: its ctime says nothing about the user
wake_r, wake_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)


def fd_ready(fd):
    if fd < 0:
        return fd == -2
    p = select.poll()                                      # not select(): the fd number may be > 1023
    p.register(fd, select.POLLIN)
    return bool(p.poll(0))


def session_over():
    return bool(ended_ns) or fd_ready(launcher_fd) or fd_ready(sandbox_fd)


def sandbox_pid():
    try:
        with open(a.sandbox_status, "rb") as f:
            return int(json.loads(f.readline())["child-pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return None                                        # not written (completely) yet


def cannot_start():
    """True if neither the launcher nor a bwrap holds the status file any more: it is
    locked by the launcher and inherited by bwrap only."""
    try:
        with open(a.sandbox_status, "rb") as f:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return True
    except FileNotFoundError:
        return True                                        # the launcher didn't get that far
    except BlockingIOError:
        return False


def mark_ended():
    global ended_ns
    ended_ns = time.time_ns()
    try:
        if a.ended_file:
            with open(a.ended_file, "w") as f:
                f.write(str(ended_ns))
    except OSError as e:                                   # the launcher then runs its own final sweep
        log(f"ERROR writing the end time: {esc(str(e))}")


def follow_sandbox():
    """Wait for the sandbox to start, then for its end (a thread, so the time is right even
    in the middle of a long sweep). The kernel reaps a PID namespace before its init counts
    as exited, so nothing in there can act after this."""
    global sandbox_fd
    while (pid := sandbox_pid()) is None:
        if fd_ready(launcher_fd) and cannot_start() and sandbox_pid() is None:
            break                                          # never started
        time.sleep(0.02)
    if pid is not None:
        try:
            sandbox_fd = os.pidfd_open(pid)
            p = select.poll()
            p.register(sandbox_fd, select.POLLIN)
            p.poll()
        except ProcessLookupError:
            sandbox_fd = -2
    mark_ended()
    os.write(wake_w, b"e")


def await_sandbox_end():
    """bwrap dies with its parent (--die-with-parent) and the sandbox with bwrap. If that
    didn't happen within a second (launcher killed before bwrap had set it up), kill it."""
    start = time.monotonic()
    while not ended_ns and time.monotonic() < start + 10:
        if sandbox_fd >= 0 and time.monotonic() > start + 1:
            try:
                signal.pidfd_send_signal(sandbox_fd, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.01)
    if not ended_ns:
        log("ERROR the sandbox's end could not be confirmed within 10 s")
        mark_ended()


def users_own(st, rel, tell=True):
    """In the final sweep: did this entry appear (or change) after the sandbox was dead?"""
    if not ended_ns or st.st_ctime_ns <= ended_ns or (st.st_dev, st.st_ino) in OURS:
        return False
    log(f"LEFT-ALONE {q(rel)}: appeared or changed after the session ended")
    if tell:
        say(f"obl: note: {q(full(rel))} appeared or changed after the session ended; left alone")
    return True


def renameat2(sfd, name, dfd, dest):
    if libc.renameat2(sfd, name, dfd, dest, RENAME_NOREPLACE) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def may_open_up(st, rel):
    """Decide whether a directory that blocks the walk may be opened up temporarily.
    Never during the startup sweep; never for directories the user doesn't own; never
    for a directory the user had locked at startup that nobody has touched since."""
    key = (st.st_dev, st.st_ino)
    rec = LOCKED.get(key)
    if recording:
        LOCKED[key] = (st.st_ctime_ns, stat.S_IMODE(st.st_mode), st.st_uid)
        why = (f"no permission (owner uid {st.st_uid}, mode {stat.S_IMODE(st.st_mode):o}); "
               "left exactly as it is")
    elif st.st_uid != UID:
        if rec is not None:
            return False                                   # foreign, reported at startup
        why = f"owned by uid {st.st_uid} and not readable; left as it is"
    elif rec is not None and rec[0] == st.st_ctime_ns:
        return False                                       # unchanged; reported at startup
    else:
        return True
    if key not in reported:
        reported.add(key)
        log(f"SKIPPED {q(rel or b'.')} ({why})")
        say(f"obl: note: not scanning {q(full(rel))}: {why}")
    return False


def restore_mode(st):
    """Mode to put back: the user's original if recorded at startup, else the found one."""
    rec = LOCKED.get((st.st_dev, st.st_ino))
    return rec[1] if rec is not None and rec[2] == st.st_uid else stat.S_IMODE(st.st_mode)


# ---- mode journal -------------------------------------------------------------------
# Write-ahead intent log, one file per watcher process: the record is on disk before the
# chmod, and struck out after the mode is back. The writer holds flock(LOCK_EX) for as
# long as it lives, so an unlocked journal is a dead watcher's. JSON lines:
#   root/quarantine  path, dev, ino (and boot id) to start looking from
#   open             dev, ino, orig, opened, path (project-relative, only a hint)
#   done             dev, ino
#   placeholder      path, dev, ino of an empty dir the launcher created (part of the head)
jfd = -1
PLACE = []         # placeholder records still to be removed
jname, jdir, jhead = "", -1, 0
PENDING = {}       # (dev, ino) -> (orig, opened), as in the journal
STUCK = set()      # keys whose mode could not be put back: their record stays
BOOT = open("/proc/sys/kernel/random/boot_id").read().strip()


def state_dir(path):
    """Open a state dir; refuse one that somebody else owns or can write."""
    fd = os.open(path, DIRFLAGS)
    st = os.fstat(fd)
    if st.st_uid != UID or st.st_mode & 0o022:
        os.close(fd)
        raise PermissionError(errno.EPERM, "state dir has an unsafe owner or mode", path)
    return fd


def jwrite(recs, sync):
    data = "".join(json.dumps(r) + "\n" for r in recs).encode()
    end = os.lseek(jfd, 0, os.SEEK_END)
    try:
        if os.write(jfd, data) != len(data):
            raise OSError(errno.ENOSPC, "short write")
        if sync:
            os.fdatasync(jfd)
    except OSError:
        os.ftruncate(jfd, end)                             # no half record for later ones to join
        raise


def jopen():
    global jfd, jname, jdir, jhead
    err = None
    for d in STATE_DIRS:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            jdir = state_dir(d)
            break
        except OSError as e:
            err = e
    else:
        raise err
    jname = f"{a.session}-{os.getpid()}-{secrets.token_hex(4)}.journal"
    # locked and complete before it gets the name recover() looks for
    jfd = os.open(jname + ".new", os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                  0o600, dir_fd=jdir)
    try:
        fcntl.flock(jfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r, qs = os.fstat(rootfd), os.fstat(qfd)
        jwrite([{"t": "root", "path": ROOT, "dev": r.st_dev, "ino": r.st_ino, "boot": BOOT},
                {"t": "quarantine", "path": Q, "dev": qs.st_dev, "ino": qs.st_ino}]
               + PLACE, sync=True)
        jhead = os.lseek(jfd, 0, os.SEEK_END)
        os.rename(jname + ".new", jname, src_dir_fd=jdir, dst_dir_fd=jdir)
        os.fsync(jdir)
    except OSError:
        os.close(jfd)                                      # never append to a headless journal
        jfd = -1
        raise


def arm(recs):
    """Make (key, orig, opened, rel) records durable. One sync for the whole batch."""
    recs = [r for r in recs if PENDING.get(r[0]) != (r[1], r[2])]
    if not recs:
        return
    try:
        if jfd < 0:
            jopen()
        jwrite([{"t": "open", "dev": k[0], "ino": k[1], "orig": o, "opened": n,
                 "path": os.fsdecode(rel)} for k, o, n, rel in recs], sync=True)
    except OSError as e:
        if a.sweep_only:
            raise                                          # reported per entry, walk goes on
        raise JournalError(f"cannot write the mode journal: {e}") from e
    for k, o, n, _rel in recs:
        PENDING[k] = (o, n)


def settle():
    """Strike out every record whose mode is back. Called between batches (one loop
    iteration, one recovery) when no directory is open, so a directory opened up several
    times in a batch costs one sync. A lost strike-out is harmless: recovery only acts on
    a directory that is still at the opened mode."""
    if jfd < 0 or not PENDING:
        return
    done = [k for k in PENDING if k not in STUCK]
    for k in done:
        del PENDING[k]
    try:
        if PENDING:
            jwrite([{"t": "done", "dev": d, "ino": i} for d, i in done], sync=False)
        else:
            os.ftruncate(jfd, jhead)
    except OSError as e:
        log(f"ERROR mode journal: {esc(str(e))}")


@atexit.register
def jclose():
    for fd in list(RESTORE):                               # normally none
        put_back(fd, RESTORE.pop(fd))
    settle()
    if jfd >= 0 and not PENDING and not PLACE:
        try:
            os.unlink(jname, dir_fd=jdir)
        except OSError:
            pass                                           # an empty journal is harmless


def wide(st):
    """(found mode, mode while opened up)"""
    m = stat.S_IMODE(st.st_mode)
    return m, m | 0o700


def open_up(fd, st, orig, rel):
    """Add u+rwx to the directory behind fd (an O_PATH fd works too). Returns what to pass
    to put_back(), or None if there was nothing to change."""
    m, opened = wide(st)
    if opened == m:
        return None
    key = (st.st_dev, st.st_ino)
    arm([(key, orig, opened, rel)])
    OURS.add(key)
    os.chmod("/proc/self/fd/%d" % fd, opened)
    return key, orig, opened


def same_perm(st, mode):
    """Compare rwx bits only: the kernel may drop setgid on chmod."""
    return (st.st_mode ^ mode) & 0o777 == 0


def put_back(fd, rec):
    """Undo open_up(), unless somebody else changed the mode meanwhile. Never raises: a
    failure leaves the record in the journal for the next sweep process."""
    if rec is None:
        return
    key, orig, opened = rec
    try:
        st = os.fstat(fd)
        if same_perm(st, opened):
            os.chmod("/proc/self/fd/%d" % fd, orig)
        elif not same_perm(st, orig):
            log(f"LEFT-ALONE ino {key[1]}: mode changed to {stat.S_IMODE(st.st_mode):o} by someone else")
    except OSError as e:
        STUCK.add(key)
        log(f"ERROR restoring mode {orig:o} of ino {key[1]}: {esc(str(e))}")


def close_dir(fd):
    try:
        put_back(fd, RESTORE.pop(fd, None))
    finally:
        os.close(fd)


def probe_unreadable(pf, rel):
    """A directory we may not open up but can search and write (e.g. a foreign drop-box
    dir): its contents can't be listed, but the control names can be checked directly."""
    if not os.access("/proc/self/fd/%d" % pf, os.W_OK | os.X_OK):
        return
    for cn in sorted(CONTROL):
        try:
            st = os.lstat(cn, dir_fd=pf)
        except OSError:
            continue
        crel = rel + b"/" + cn if rel else cn
        if recording:
            IGNORE.add((st.st_dev, st.st_ino))             # pre-existing: the user's
        else:
            quarantine(pf, cn, crel)


def opendir_at(pfd, name, rel, defer=None):
    """openat(pfd, name, O_DIRECTORY|O_NOFOLLOW). If permissions block it, open it up
    only when may_open_up() allows; the mode is restored when the fd is closed. With
    defer (a list), a blocked directory is noted there instead, to be journaled in a batch."""
    try:
        return os.open(name, DIRFLAGS, dir_fd=pfd)
    except PermissionError:
        pass
    if defer is not None:
        defer.append(name)
        raise Skip()
    # "." needs search permission on pfd itself, so the root is reached through a dup
    pf = os.dup(pfd) if name == b"." else os.open(name, PATHFLAGS, dir_fd=pfd)
    try:
        st = os.fstat(pf)
        if not may_open_up(st, rel):
            probe_unreadable(pf, rel)
            raise Skip()
        orig = restore_mode(st)
        rec = open_up(pf, st, orig, rel)
        try:
            fd = os.open("/proc/self/fd/%d" % pf, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except BaseException:
            put_back(pf, rec)
            raise
        RESTORE[fd] = rec
        log(f"OPENED-UP {q(rel or b'.')} (blocked the walk; changed during the session; mode restored to {orig:o} afterwards)")
        return fd
    finally:
        os.close(pf)


def blocked_records(dfd, drel, names):
    """Journal records for those subdirectories that will have to be opened up. They are
    written in batches: a sync takes milliseconds, and one per directory would let the
    sandbox stall the heartbeat with a few hundred locked directories."""
    recs = []
    for name in names:
        try:
            pf = os.open(name, PATHFLAGS, dir_fd=dfd)
        except OSError:
            continue                                       # opendir_at() will deal with it
        try:
            st = os.fstat(pf)
            rel = drel + b"/" + name if drel else name
            m, opened = wide(st)
            if m & 0o500 != 0o500 and may_open_up(st, rel):
                recs.append(((st.st_dev, st.st_ino), restore_mode(st), opened, rel))
        finally:
            os.close(pf)
    return recs


def ensure_search(dfd, rel):
    """Called when a lookup inside an open directory fails with EACCES (readable but not
    searchable): same policy as opendir_at."""
    st = os.fstat(dfd)
    if dfd in RESTORE or not may_open_up(st, rel):
        raise Skip()
    RESTORE[dfd] = open_up(dfd, st, restore_mode(st), rel)
    log(f"OPENED-UP {q(rel or b'.')} (not searchable; changed during the session; mode restored afterwards)")


def lstat_at(pfd, name, prel):
    try:
        return os.lstat(name, dir_fd=pfd)
    except PermissionError:
        ensure_search(pfd, prel)
        return os.lstat(name, dir_fd=pfd)


def ensure_writable(pfd, prel):
    """The same policy once more, for changing an entry of the open directory pfd."""
    st = os.fstat(pfd)
    if stat.S_IMODE(st.st_mode) & 0o300 != 0o300:
        if pfd in RESTORE or not may_open_up(st, prel):
            raise PermissionError(errno.EACCES, "parent directory not writable")
        RESTORE[pfd] = open_up(pfd, st, restore_mode(st), prel)


def move(pfd, name, dfd, dest, rel, prel):
    try:
        renameat2(pfd, name, dfd, dest)
        return
    except PermissionError:
        pass
    # parent not writable, or a directory entry not writable (moving a directory to
    # another parent needs write access to it): open them up under the same policy
    ensure_writable(pfd, prel)
    efd, erec = None, None
    st = os.lstat(name, dir_fd=pfd)
    if (not recording and stat.S_ISDIR(st.st_mode) and st.st_uid == UID
            and stat.S_IMODE(st.st_mode) & 0o300 != 0o300):
        efd = os.open(name, PATHFLAGS, dir_fd=pfd)
    try:
        if efd is not None:
            est = os.fstat(efd)
            erec = open_up(efd, est, stat.S_IMODE(est.st_mode), rel)
        renameat2(pfd, name, dfd, dest)
    finally:
        if efd is not None:
            put_back(efd, erec)                              # the entry keeps its mode
            os.close(efd)


def fail(rel, reason):
    failures.append((rel, reason))
    log(f"UNMOVABLE {q(rel)} ({reason})")
    say(f"obl: WARNING: control entry could not be moved or renamed, it is STILL IN THE PROJECT: "
        f"{q(full(rel))} ({reason})")
    if not a.sweep_only:
        die("an entry could not be quarantined; ending the session (fail closed)")


def guarded(rel):
    """Besides the control names: paths that get a look from quarantine()."""
    return rel in LINKS or rel in GUARD or rel in ABOVE


def relink(pfd, name, rel):
    """Put a kept symlink back where nothing is now."""
    if not a.sweep_only and session_over():
        raise SessionOver
    try:
        try:
            os.symlink(LINKS[rel], name, dir_fd=pfd)
        except PermissionError:
            ensure_writable(pfd, rel.rpartition(b"/")[0])
            os.symlink(LINKS[rel], name, dir_fd=pfd)
    except (FileExistsError, FileNotFoundError):
        return                                             # its own event follows; or the parent is gone
    except OSError as e:
        fail(rel, f"the link is gone and could not be put back: {os.strerror(e.errno or 0)}")
        return
    log(f"RELINKED {q(rel)} -> {q(LINKS[rel])}")
    if ("relinked", rel) not in reported:                  # once: the sandbox could repeat it endlessly
        reported.add(("relinked", rel))
        say(f"obl: put back the link {q(rel)} -> {q(LINKS[rel])}, deleted or replaced during the session")


def quarantine(pfd, name, rel):
    """Move control entry `name` (in verified dir fd pfd) out of the project. If a kept link
    belongs there, see to it that it's there."""
    global count, inplace
    prel = rel.rpartition(b"/")[0]
    try:
        st = lstat_at(pfd, name, prel)
        if rel in LINKS and stat.S_ISLNK(st.st_mode) and os.readlink(name, dir_fd=pfd) == LINKS[rel]:
            return
    except FileNotFoundError:
        if rel in LINKS:
            relink(pfd, name, rel)
        return
    except Skip:
        return
    if ignored(st) or rel in ABOVE and name not in CONTROL and not stat.S_ISLNK(st.st_mode):
        return
    if not a.sweep_only and session_over():                # after the lstat: what it saw is from the session
        raise SessionOver
    if users_own(st, rel):
        return
    dest = b"q-%s-%d-%d" % (SESSION, os.getpid(), count)     # bounded length
    try:
        move(pfd, name, qfd, dest, rel, prel)
        count += 1
        log(f"QUARANTINED {q(rel)} -> {q(dest)}")
        say(f"obl: QUARANTINED control entry created during the session: {q(rel)} -> {q(Q + '/' + dest.decode())}")
        if rel in LINKS:
            relink(pfd, name, rel)
        return
    except FileNotFoundError:
        return
    except OSError as e1:
        r1 = os.strerror(e1.errno) if e1.errno else str(e1)
    side = name + b".obl-quarantined-" + secrets.token_hex(4).encode()
    try:
        move(pfd, name, pfd, side, rel, prel)
        inplace += 1
        log(f"RENAMED-IN-PLACE {q(rel)} -> {q(side)} (move to quarantine failed: {r1})")
        say(f"obl: WARNING: could not move {q(rel)} to the quarantine dir ({r1}); "
            f"renamed it in place to {q(side)}")
        if rel in LINKS:
            relink(pfd, name, rel)
    except FileNotFoundError:
        return
    except OSError as e2:
        r2 = os.strerror(e2.errno) if e2.errno else str(e2)
        fail(rel, f"move: {r1}; rename in place: {r2}")


def bare_check(dfd, drel):
    """A directory that has just become a bare repository (git's is_git_directory(): HEAD and
    objects/ and refs/, or HEAD and commondir) is not one any more afterwards: the newest of those
    entries goes to the quarantine. Judged by names, not by what HEAD says: later writes to a file
    raise no event. Entries that were there at the start (pinned, ignored) are the user's."""
    if recording:
        return

    def kind(n):
        try:
            m = os.stat(n, dir_fd=dfd).st_mode
        except OSError:
            return None
        return "dir" if stat.S_ISDIR(m) else "file" if stat.S_ISREG(m) else None

    for _ in BARE_NAMES:                                   # one pass per entry at most
        try:
            os.lseek(dfd, 0, os.SEEK_SET)
            found = {os.fsencode(n) for n in os.listdir(dfd)}
        except OSError:
            return
        if not is_bare_layout(found, kind):
            return
        cands = []
        for n in BARE_NAMES & found:
            try:
                st = os.lstat(n, dir_fd=dfd)
            except OSError:
                continue
            if not ignored(st):
                cands.append((st.st_ctime_ns, n))
        if not cands:
            return
        n = max(cands)[1]
        quarantine(dfd, n, drel + b"/" + n if drel else n)


def open_rel(rel):
    """Open directory rel (bytes, relative to root) component by component, no symlinks.
    Raises Skip for a directory that must be left alone."""
    # a fresh description, not a dup: on btrfs a listing through a dup of rootfd misses
    # entries created after rootfd was opened (same as fdpath.open_rel)
    fd = opendir_at(rootfd, b".", b"")
    cur = b""
    try:
        for comp in [c for c in rel.split(b"/") if c and c != b"."]:
            if comp == b"..":
                raise OSError(errno.EPERM, "dotdot")
            cur = cur + b"/" + comp if cur else comp
            nfd = opendir_at(fd, comp, cur)
            close_dir(fd)
            fd = nfd
        return fd
    except BaseException:
        close_dir(fd)
        raise


ifd = -1
wds = {}


def add_watch(dfd, rel):
    if ifd < 0:
        return
    if len(wds) >= a.max_watches:
        die(f"watch limit ({a.max_watches}) reached; ending the session (fail closed)")
    mask = MASK | (IN_DELETE | IN_MOVED_FROM if rel in HELD else 0)
    for last in (False, True):
        wd = libc.inotify_add_watch(ifd, b"/proc/self/fd/%d" % dfd, mask)
        if wd >= 0:
            wds[wd] = rel
            return
        e = ctypes.get_errno()
        if e == errno.ENOSPC:
            die("kernel inotify watch limit reached; ending the session (fail closed)")
        if e in (errno.ENOENT, errno.ENOTDIR):
            return
        if e != errno.EACCES:
            die(f"inotify_add_watch failed: {os.strerror(e)}")
        # The kernel wants read permission at this moment, and the sandbox can chmod its
        # directories between our open() and now. Same policy as any blocked directory,
        # one retry. The caller still lists it through dfd either way.
        if not last:
            try:
                ensure_search(dfd, rel)
            except Skip:
                break
    unscannable(rel, "could not be watched (permissions changed)", "UNWATCHED")


def unscannable(rel, why, tag="UNSCANNED"):
    """The sandbox won a chmod race: record it once, leave it to the next sweeps."""
    if (tag, rel) not in reported:
        reported.add((tag, rel))
        log(f"{tag} {q(rel or b'.')} ({why}); left to the periodic and final sweeps")


def sweep(rel=b"", watch=False):
    """Walk from rel by directory fds; quarantine new control entries; (re)watch dirs.
    In --sweep-only mode a failure on one entry never stops the walk."""
    try:
        top = open_rel(rel)
    except Skip:
        return
    except OSError as e:
        if a.sweep_only:
            fail(rel or b".", f"cannot open: {os.strerror(e.errno or 0)}")
        elif e.errno == errno.EACCES:
            unscannable(rel, "permissions changed while it was being opened")
        return
    stack = [(top, rel, 0)]
    try:
        while stack and not stopping:
            dfd, drel, depth = stack.pop()
            blocked, second = [], False

            def names():
                """The directory's entries, then the blocked subdirectories again."""
                nonlocal second
                os.lseek(dfd, 0, os.SEEK_SET)              # btrfs: entries newer than open()
                found = [os.fsencode(n) for n in sorted(os.listdir(dfd))]
                if b"HEAD" in found and (b"commondir" in found or (b"objects" in found and b"refs" in found)):
                    bare_check(dfd, drel)
                yield from found
                yield from (n for n in HELD.get(drel, ()) if n not in found)
                if blocked and not stopping:
                    second = True
                    try:
                        arm(blocked_records(dfd, drel, blocked))
                    except OSError:
                        pass                               # --sweep-only: each one fails by name
                    yield from blocked

            try:
                if depth > a.max_depth:
                    if a.sweep_only:
                        fail(drel, f"deeper than {a.max_depth} levels, not swept")
                        continue
                    die(f"directory depth > {a.max_depth}; ending the session (fail closed)")
                if watch:
                    st = os.fstat(dfd)
                    if (st.st_dev, st.st_ino) not in KNOWN:
                        if session_over():                 # checked after the fstat, as in quarantine()
                            raise SessionOver
                        KNOWN.add((st.st_dev, st.st_ino))
                    add_watch(dfd, drel)
                for bname in names():
                    if stopping:
                        break
                    crel = (drel + b"/" + bname) if drel else bname
                    try:
                        if bname in CONTROL or crel in LINKS or crel in GUARD:
                            quarantine(dfd, bname, crel)   # skips ignored identities
                            continue                       # never descend into control entries
                        st = lstat_at(dfd, bname, drel)
                        if crel in ABOVE:
                            quarantine(dfd, bname, crel)
                        if stat.S_ISDIR(st.st_mode):
                            if ignored(st):
                                continue                   # read-only mount or placeholder: nothing can change in it
                            if KNOWN and (st.st_dev, st.st_ino) not in KNOWN and users_own(st, crel, tell=False):
                                continue                   # e.g. a repo the user moved in just now
                            stack.append((opendir_at(dfd, bname, crel, None if second else blocked),
                                          crel, depth + 1))
                    except Skip:
                        if not os.access("/proc/self/fd/%d" % dfd, os.X_OK):
                            break                          # this dir itself isn't searchable
                        continue
                    except (FileNotFoundError, NotADirectoryError):
                        continue                           # gone, or swapped for a non-dir
                    except OSError as e:
                        if e.errno == errno.ELOOP:
                            continue                       # swapped for a symlink: not followed
                        if a.sweep_only:
                            fail(crel, f"cannot scan: {os.strerror(e.errno or 0)}")
                            continue
                        if e.errno == errno.EACCES:        # re-locked while we were at it
                            unscannable(crel, "permissions changed while it was being scanned")
                            continue
                        raise
            finally:
                close_dir(dfd)
    finally:
        for dfd, _r, _d in stack:
            close_dir(dfd)


def handle(wd, mask, name):
    """Returns True when a full resync is needed."""
    parent = wds.get(wd)
    if parent is None:
        return False
    crel = (parent + b"/" + name) if parent else name
    if mask & (IN_DELETE | IN_MOVED_FROM) and crel not in LINKS:
        return False
    if name not in CONTROL and not mask & IN_ISDIR and not guarded(crel) and name not in BARE_NAMES:
        return False                                       # a plain file: nothing to do or open
    try:
        pfd = open_rel(parent)
    except Skip:
        return False
    except OSError:
        return True                                        # parent moved or replaced: resync
    try:
        if name in BARE_NAMES:
            bare_check(pfd, parent)
        if name in CONTROL or crel in LINKS or crel in GUARD or (crel in ABOVE and not mask & IN_ISDIR):
            quarantine(pfd, name, crel)
        elif mask & IN_ISDIR:
            sweep(crel, watch=True)
        return False
    finally:
        close_dir(pfd)


def arm_events(events):
    """One sync for all new directories of an event batch that arrived already locked."""
    by_parent = {}
    for wd, mask, name in events:
        if mask & IN_ISDIR and not mask & (IN_DELETE | IN_MOVED_FROM) and wd in wds and name not in CONTROL:
            by_parent.setdefault(wds[wd], set()).add(name)
    recs = []
    for parent, names in by_parent.items():
        if stopping:
            return
        try:
            pfd = open_rel(parent)
        except (Skip, OSError):
            continue                                       # handle() deals with it
        try:
            recs += blocked_records(pfd, parent, names)
        finally:
            close_dir(pfd)
    arm(recs)


def replay(fd):
    """Read a dead watcher's journal: (header records, {(dev, ino): (orig, opened, path)})."""
    heads, want = {}, {}
    with open(os.dup(fd), "rb") as f:
        data = f.read()
    for ln in data.split(b"\n")[:-1]:                      # a torn last line was never acted on
        r = json.loads(ln)
        if r["t"] == "open":
            if r["opened"] != r["opened"] & 0o7777 or r["orig"] != r["orig"] & 0o7777:
                raise ValueError("bad mode")
            want[(r["dev"], r["ino"])] = (r["orig"], r["opened"], os.fsencode(r["path"]))
        elif r["t"] == "done":
            want.pop((r["dev"], r["ino"]), None)
        elif r["t"] == "placeholder":
            heads.setdefault("placeholders", []).append(r)
        else:
            heads[r["t"]] = r
    return heads, want


def open_root(head, boot):
    """O_PATH fd of a recorded root if it is still the same directory, and its device map:
    btrfs device numbers are assigned per mount and change over a reboot."""
    top = os.open(head["path"], PATHFLAGS)
    st = os.fstat(top)
    if st.st_ino != head["ino"] or (boot == BOOT and st.st_dev != head["dev"]):
        os.close(top)
        raise FileNotFoundError(errno.ENOENT, "not the recorded directory", head["path"])
    return top, ({st.st_dev: head["dev"]} if boot != BOOT else {})


def remove_placeholders(head, recs, boot):
    """rmdir the launcher's placeholders: same (dev, ino) at the same path, ours, still mode
    0555, and empty (rmdir checks that). Anything else is somebody's and stays."""
    top, dev = open_root(head, boot)
    try:
        for r in recs:
            *parents, name = [c for c in os.fsencode(r["path"]).split(b"/") if c]
            fd = os.dup(top)
            try:
                for c in parents:
                    nfd = os.open(c, PATHFLAGS, dir_fd=fd)
                    os.close(fd)
                    fd = nfd
                st = os.lstat(name, dir_fd=fd)
                if ((dev.get(st.st_dev, st.st_dev), st.st_ino) == (r["dev"], r["ino"]) and stat.S_ISDIR(st.st_mode)
                        and st.st_uid == UID and stat.S_IMODE(st.st_mode) == 0o555):
                    os.rmdir(name, dir_fd=fd)
            except OSError:
                pass                                       # gone, not empty, or not reachable
            finally:
                os.close(fd)
    finally:
        os.close(top)


def restore_tree(head, want, boot):
    """Walk from a recorded root (fds only, no symlinks) and put back the modes in want,
    matched by (dev, ino) so a renamed directory is found too. Entries are removed from
    want when dealt with. Returns (number restored, True if everything was looked at)."""
    n, complete = 0, True
    above = {b""}                                          # recorded paths and their parents
    for _o, _n, path in want.values():
        while path:
            above.add(path)
            path = path.rpartition(b"/")[0]
    try:
        top, dev = open_root(head, boot)
    except OSError:
        return 0, False
    stack = [(top, b"", 0)]
    try:
        while stack and want and not stopping:
            pf, rel, depth = stack.pop()
            fd = -1
            try:
                st = os.fstat(pf)
                key = (dev.get(st.st_dev, st.st_dev), st.st_ino)
                rec = want.get(key)
                if rec and (st.st_uid != UID or not same_perm(st, rec[1])):
                    if not same_perm(st, rec[0]):
                        log(f"LEFT-ALONE {q(rel or b'.')}: mode is {stat.S_IMODE(st.st_mode):o} now, "
                            f"changed by someone else (was {rec[0]:o} before obl opened it)")
                    del want[key]
                    rec = None
                if len(want) > (rec is not None) and depth >= a.max_depth:
                    complete = False
                elif len(want) > (rec is not None):        # more to find, maybe below
                    blocked = None
                    if st.st_uid == UID and st.st_mode & 0o500 != 0o500:
                        # only to get at a recorded directory below, or (final sweep) under
                        # the same policy as the sweep itself
                        if not (rel in above or (a.sweep_only and may_open_up(st, rel))):
                            complete = False
                            continue
                        blocked = open_up(pf, st, stat.S_IMODE(st.st_mode), rel)
                    try:
                        fd = os.open("/proc/self/fd/%d" % pf, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                        for name in os.listdir(fd):
                            name = os.fsencode(name)
                            try:
                                if stat.S_ISDIR(os.lstat(name, dir_fd=fd).st_mode):
                                    stack.append((os.open(name, PATHFLAGS, dir_fd=fd),
                                                  rel + b"/" + name if rel else name, depth + 1))
                            except (FileNotFoundError, NotADirectoryError):
                                pass
                    except OSError:
                        complete = False
                    finally:
                        put_back(pf, blocked)
                if rec:
                    if same_perm(os.fstat(pf), rec[1]):
                        os.chmod("/proc/self/fd/%d" % pf, rec[0])
                        OURS.add((st.st_dev, st.st_ino))
                        log(f"RESTORED {q(rel or b'.')} to mode {rec[0]:o}")
                        n += 1
                    del want[key]
            finally:
                if fd >= 0:
                    os.close(fd)
                os.close(pf)
    finally:
        for pf, _r, _d in stack:
            os.close(pf)
    return n, complete and not stopping


def recover():
    """Put back the modes a dead watcher (SIGKILL, crash, power loss) left opened up. Runs
    before anything else looks at the tree: in the final sweep, and at the next start."""
    for d in STATE_DIRS:
        try:
            dfd = state_dir(d)
        except FileNotFoundError:
            continue
        except OSError as e:
            say(f"obl: WARNING: not reading the mode journals in {q(d)}: {esc(str(e))}")
            continue
        for name in sorted(os.listdir(dfd)):
            if not name.endswith(".journal") or stopping:
                continue
            path = os.path.join(d, name)
            try:
                fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            except FileNotFoundError:
                continue
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue                               # its watcher is alive
                if os.fstat(fd).st_nlink == 0:
                    continue                               # another process just handled it
                heads, want = replay(fd)
                n, complete = 0, True
                if want:
                    boot = heads["root"]["boot"]
                    n, complete = restore_tree(heads["root"], want, boot)
                    if want:                               # a moved entry keeps its record
                        m, c2 = restore_tree(heads["quarantine"], want, boot)
                        n, complete = n + m, complete and c2
                if n:
                    say(f"obl: restored the permissions of {n} director{'y' if n == 1 else 'ies'} "
                        "an interrupted obl watcher had left opened up")
                for orig, opened, rel in want.values():
                    where = q(heads["root"]["path"] + "/" + os.fsdecode(rel))
                    if complete:
                        log(f"GONE {where} (mode was {orig:o}); nothing to restore")
                    else:
                        log(f"UNRESTORED {where} (mode was {orig:o}, opened to {opened:o})")
                        say(f"obl: WARNING: could not find {where} to restore its mode {orig:o} "
                            f"(left at {opened:o}); kept in {q(path)}, retried at the next start")
                if heads.get("placeholders"):
                    try:
                        remove_placeholders(heads["root"], heads["placeholders"], heads["root"]["boot"])
                    except OSError:                        # root not there (unmounted?): next time
                        continue
                if complete or not want:
                    os.unlink(name, dir_fd=dfd)
            except JournalError:
                raise
            except Exception as e:                         # never block a start on an old journal
                say(f"obl: WARNING: mode journal {q(path)} not processed: {esc(repr(e))}")
            finally:
                os.close(fd)
        os.close(dfd)


def final_sweep():
    """One sweep over the whole tree with the sandbox gone. Returns the exit code."""
    before = count, inplace
    sweep()
    settle()
    if stopping:
        die("final sweep interrupted", 3)
    if failures or (count, inplace) != before:
        say(f"obl: final sweep done: {count - before[0]} moved to quarantine, {inplace - before[1]} renamed in place, "
            f"{len(failures)} could not be handled")
    if failures:
        say(f"obl: ERROR: {len(failures)} control entr{'y' if len(failures) == 1 else 'ies'} "
            "could not be moved or renamed and are still in the project:")
        for rel, why in failures:
            say(f"obl:   {q(full(rel))}  ({why})")
        return 6
    return 0


if a.sweep_only and a.sandbox_status:
    # the watcher died; make sure the sandbox is dead too, and learn (about) since when
    try:
        ended_ns = int(open(a.ended_file).read())
    except (OSError, ValueError):
        threading.Thread(target=follow_sandbox, daemon=True).start()
        launcher_fd = -2
        await_sandbox_end()
recover()
settle()
if a.recover_only:
    sys.exit(0)
if a.sweep_only:
    sys.exit(final_sweep())

if a.placeholders:
    for p in open(a.placeholders, "rb").read().split(b"\0"):
        if p:
            st = os.lstat(p)                                # created by the launcher just now
            PLACE.append({"t": "placeholder", "path": os.path.relpath(os.fsdecode(p), ROOT),
                          "dev": st.st_dev, "ino": st.st_ino})
    if PLACE:
        try:
            jopen()
        except OSError as e:
            die(f"cannot record the placeholder dirs: {esc(str(e))}")
if a.launcher_pid:
    try:
        launcher_fd = os.pidfd_open(a.launcher_pid)
        if os.getppid() != a.launcher_pid:                  # died (and the pid maybe reused) before that
            launcher_fd = -2
    except ProcessLookupError:
        launcher_fd = -2
    try:
        os.setsid()
    except PermissionError:
        pass                                                # already a process group leader
if a.sandbox_status:
    threading.Thread(target=follow_sandbox, daemon=True).start()
ifd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
if ifd < 0:
    die("inotify_init1 failed")
try:
    sweep(watch=True)                 # startup sweep: records, never changes permissions
    if stopping:
        sys.exit(0)
    recording = False
    save_records()
    log(f"READY watching {len(wds)} directories under {esc(ROOT)}; {len(LOCKED)} not scannable")
    print("watcher ready", flush=True)
except SessionOver:
    pass                              # the launcher died before any sandbox: only placeholders to remove
deadline = time.monotonic() + a.lifetime
next_sweep = time.monotonic() + a.sweep_interval
next_beat = 0.0
signal.set_wakeup_fd(wake_w)              # so a signal between the check and select() isn't slept over
try:
    while time.monotonic() < deadline and not stopping and not session_over():
        now = time.monotonic()
        if a.heartbeat and now >= next_beat:
            with open(a.heartbeat, "w") as hb:
                hb.write(str(time.time()))
            next_beat = now + 1.0
        r, _, _ = select.select([ifd, wake_r] + ([launcher_fd] if launcher_fd >= 0 else []), [], [], max(0.0, min(next_sweep - now, next_beat - now, 1.0)))
        need_full = False
        if ifd in r:
            try:
                buf = os.read(ifd, 1 << 20)
            except BlockingIOError:
                buf = b""
            i, events = 0, []
            while i + 16 <= len(buf):
                wd, mask, _cookie, ln = struct.unpack_from("iIII", buf, i)
                events.append((wd, mask, buf[i + 16:i + 16 + ln].rstrip(b"\0")))
                i += 16 + ln
            try:
                arm_events(events)
            except JournalError as e:
                die(esc(str(e)))
            for wd, mask, name in events:
                if stopping or session_over():
                    break
                if mask & IN_Q_OVERFLOW:
                    log("OVERFLOW inotify queue overflowed; full sweep")
                    need_full = True
                    continue
                if mask & IN_IGNORED:
                    wds.pop(wd, None)
                    continue
                if mask & (IN_DELETE_SELF | IN_MOVE_SELF):
                    need_full = need_full or bool(mask & IN_MOVE_SELF)
                    continue
                try:
                    need_full = handle(wd, mask, name) or need_full
                except SystemExit:
                    raise
                except Exception as e:                         # never crash on one event
                    log(f"ERROR handling event {q(name)}: {esc(repr(e))}")
                    need_full = True
        if (need_full or time.monotonic() >= next_sweep) and not session_over():
            try:
                sweep(watch=True)
            except SystemExit:
                raise
            except Exception as e:
                die(f"full sweep failed: {esc(repr(e))}")
            next_sweep = time.monotonic() + a.sweep_interval
        settle()
except SessionOver:
    pass

if stopping or not session_over():
    sys.exit(0)                           # asked to stop, or --lifetime reached
if fd_ready(launcher_fd) and not ended_ns:
    log("ORPHANED the launcher is gone; ending the session")
if recording:
    rc = 0                                # nothing ever ran in the tree
else:
    await_sandbox_end()
    a.sweep_only = True                   # from here on like --sweep-only: no failure stops the sweep
    rc = final_sweep()
if PLACE:
    try:
        remove_placeholders({"path": ROOT, "dev": os.fstat(rootfd).st_dev, "ino": os.fstat(rootfd).st_ino}, PLACE, BOOT)
        PLACE.clear()
    except OSError as e:
        log(f"ERROR removing placeholder dirs: {esc(str(e))}")
if fd_ready(launcher_fd):                 # nobody else will
    for p in (a.sandbox_status, a.ended_file):
        if p:
            try:
                os.unlink(p)
            except OSError:
                pass
sys.exit(rc or 10)
