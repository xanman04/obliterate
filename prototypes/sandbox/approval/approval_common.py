"""Shared pieces of the obl approval path (all of it runs OUTSIDE the sandbox).

Used by approval-service.py, obl-approve (the pane), approval_client.py and
escalation-broker.py. Everything that arrives from the sandbox (argv, paths, the
agent's reason, git details built from agent input) is treated as hostile text.

Contents:
  - limits and snapshot validation / canonical form / content digest
  - peer checks: SO_PEERCRED uid + PID namespace, with SO_PEERPIDFD to rule out PID
    reuse between reading the credentials and reading /proc/<pid>/ns/pid
  - descriptor-based path resolution beneath the project (no symlinks, no ..), the
    same approach as control-watcher.py's open_rel
  - display escaping and layout for the pane (hostile text never reaches the
    terminal raw; every visual line starts with text the pane wrote itself)
"""
import hashlib, json, os, re, select, signal, socket, stat, struct, unicodedata

# ---------------------------------------------------------------- limits
MAX_LINE = 1 << 20          # one JSON message
MAX_ARGC = 256
MAX_ARG = 65536             # characters per argument
MAX_ARGV_TOTAL = 262144     # characters over all arguments
MAX_PATH = 4096
MAX_REASON = 2000
MAX_GIT_FIELDS = 16
MAX_GIT_LIST = 200
MAX_GIT_STR = 4000
GUARD_SECONDS = 0.5         # keys ignored after a request is shown (pane AND service)

# Linux SO_PEERPIDFD (asm-generic/socket.h, kernel >= 6.5). Python 3.14 has no constant.
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)


class Invalid(Exception):
    pass


class PeerRefused(Exception):
    pass


# ---------------------------------------------------------------- JSON line I/O
def canonical(obj):
    """Deterministic JSON (sorted keys, ASCII only; lone surrogates become \\udcxx)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _no_dup_pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Invalid("duplicate key in JSON object")
    return dict(pairs)


def loads(line):
    """Parse one JSON message; duplicate keys refused (what is shown is what is stored)."""
    try:
        return json.loads(line, object_pairs_hook=_no_dup_pairs)
    except (ValueError, RecursionError) as e:
        raise Invalid(f"malformed JSON: {e.__class__.__name__}")


LOG_CAP = 5 << 20   # bytes; a flood can't fill the disk through the logs


def append_log(path, obj):
    """Append one JSON line; stop (with one marker line) once the file reaches LOG_CAP."""
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    if size >= LOG_CAP:
        return
    line = canonical(obj) + "\n"
    if size + len(line) >= LOG_CAP:
        line = canonical({"ev": "log-full", "t": obj.get("t")}) + "\n"
    with open(path, "a") as f:
        f.write(line)


def send_msg(sock, obj):
    sock.sendall((canonical(obj) + "\n").encode())


class LineReader:
    """Reads newline-terminated messages from a socket with a size limit."""

    def __init__(self, sock, limit=MAX_LINE):
        self.sock, self.limit, self.buf, self.eof = sock, limit, b"", False

    def pending(self):
        return b"\n" in self.buf

    def fill(self):
        """One recv (call after select says readable). Returns False on EOF."""
        data = self.sock.recv(65536)
        if not data:
            self.eof = True
            return False
        self.buf += data
        if len(self.buf) > self.limit and b"\n" not in self.buf[:self.limit + 1]:
            raise Invalid("message too long")
        return True

    def next(self):
        if b"\n" not in self.buf:
            return None
        line, self.buf = self.buf.split(b"\n", 1)
        if len(line) > self.limit:
            raise Invalid("message too long")
        return loads(line.decode("utf-8", "strict"))

    def read_one(self, timeout):
        """Block (bounded by timeout seconds) until one message; None on EOF/timeout."""
        import time
        end = time.monotonic() + timeout
        while True:
            m = self.next()
            if m is not None:
                return m
            left = end - time.monotonic()
            if left <= 0 or self.eof:
                return None
            r, _, _ = select.select([self.sock], [], [], left)
            if r and not self.fill():
                return None


# ---------------------------------------------------------------- peers
def ns_id(path):
    st = os.stat(path)
    return (st.st_dev, st.st_ino)


def own_pidns():
    return ns_id("/proc/self/ns/pid")


def sandbox_pidns(info_file):
    """PID namespace of the obl sandbox from bwrap --info-fd output, or None if unknown."""
    if not info_file:
        return None
    try:
        with open(info_file) as f:
            child = int(json.load(f)["child-pid"])
        return ns_id(f"/proc/{child}/ns/pid")
    except (OSError, ValueError, KeyError, TypeError):
        return None


def sandbox_identity(info_file):
    """What identifies the session sandbox right now: the pid of its PID 1 from the bwrap info
    file, that process's start time (so a reused pid is told apart) and its PID namespace id.
    None when the sandbox is not there. enter.py re-checks all three before entering."""
    try:
        with open(info_file) as f:
            pid = int(json.load(f)["child-pid"])
        with open(f"/proc/{pid}/stat", "rb") as f:
            start = int(f.read().rsplit(b")", 1)[1].split()[19])
        ns = list(ns_id(f"/proc/{pid}/ns/pid"))
        with open(f"/proc/{pid}/stat", "rb") as f:                      # same process after reading the namespace
            again = int(f.read().rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return None
    return {"pid": pid, "start": start, "pidns": ns} if start == again else None


def peer_info(sock):
    """(pid, uid, pidns) of the connected peer.

    SO_PEERCRED gives pid/uid as of connect(). The PID namespace is read from
    /proc/<pid>/ns/pid; to rule out the peer having exited and its pid number having
    been reused in between, the peer's pidfd (SO_PEERPIDFD, same pattern as systemd
    and dbus-broker) is checked to still refer to a live process AFTER the read.
    Raises PeerRefused when the identity can't be established."""
    pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if pid <= 0:
        raise PeerRefused("peer is in a PID namespace this process cannot see")
    pidfd = None
    try:
        try:
            pidfd = sock.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
        except OSError:
            pidfd = None   # older kernel: fall back to the plain pid (documented)
        try:
            ns = ns_id(f"/proc/{pid}/ns/pid")
        except OSError:
            raise PeerRefused("peer process is gone")
        if pidfd is not None:
            try:
                signal.pidfd_send_signal(pidfd, 0)
            except ProcessLookupError:
                raise PeerRefused("peer process exited during the check")
            except PermissionError:
                pass   # alive but not signalable by us: still alive, so the pid was not reused
    finally:
        if pidfd is not None:
            os.close(pidfd)
    return pid, uid, ns


def check_host_peer(sock, info_file):
    """Accept only a same-user process in OUR PID namespace (the host's), and never one in
    the obl sandbox's PID namespace. The positive check doesn't depend on the sandbox info
    being available yet. Returns the peer pid."""
    pid, uid, ns = peer_info(sock)
    if uid != os.getuid():
        raise PeerRefused("peer belongs to another user")
    sb = sandbox_pidns(info_file)
    if sb is not None and sb == own_pidns():
        raise PeerRefused("this service is itself inside the sandbox PID namespace; refusing everything")
    if sb is not None and ns == sb:
        raise PeerRefused("peer is a process of the obl sandbox")
    if ns != own_pidns():
        raise PeerRefused("peer is not in the host PID namespace")
    return pid


def check_sandbox_peer(sock, info_file):
    """Accept only a same-user process in the obl sandbox's PID namespace (git broker rule)."""
    pid, uid, ns = peer_info(sock)
    sb = sandbox_pidns(info_file)
    if uid != os.getuid() or sb is None or ns != sb:
        raise PeerRefused("caller is not a process of this obl sandbox")
    return pid


def check_private_dir(path):
    """Directory exists, is not a symlink, is ours and has no group/other permissions."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise PeerRefused(f"{path} is not a directory")
    if st.st_uid != os.getuid():
        raise PeerRefused(f"{path} is not owned by you")
    if st.st_mode & 0o077:
        raise PeerRefused(f"{path} is accessible by other users (mode {st.st_mode & 0o777:o})")


# ---------------------------------------------------------------- paths
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def rel_components(root, path):
    """Components of path relative to root. Absolute paths must start with root. '..'
    is refused outright (not normalised away), '.' and empty components are dropped."""
    if not isinstance(path, str) or not path or len(path) > MAX_PATH or "\0" in path:
        raise Invalid("bad path")
    if path.startswith("/"):
        if path == root:
            path = ""
        elif path.startswith(root + "/"):
            path = path[len(root) + 1:]
        else:
            raise Invalid("directory must be inside the project")
    comps = [c for c in path.split("/") if c not in ("", ".")]
    if any(c == ".." for c in comps):
        raise Invalid("'..' is not allowed in the directory")
    return comps


def open_beneath(rootfd, comps):
    """Open a directory beneath rootfd, one component at a time with O_NOFOLLOW (a symlink
    anywhere fails with ELOOP/ENOTDIR). Returns an fd the caller closes."""
    fd = os.dup(rootfd)
    try:
        for c in comps:
            nfd = os.open(c, DIRFLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_abs_nofollow(path):
    """Open an absolute directory path from / with O_NOFOLLOW on every component."""
    if not path.startswith("/"):
        raise Invalid("path must be absolute")
    root = os.open("/", DIRFLAGS)
    try:
        return open_beneath(root, [c for c in path.split("/") if c])
    finally:
        os.close(root)


def is_within(child, parent):
    return child == parent or child.startswith(parent.rstrip("/") + "/")


# ---------------------------------------------------------------- snapshots
def _str(x, what, limit):
    if not isinstance(x, str):
        raise Invalid(f"{what} must be a string")
    if len(x) > limit:
        raise Invalid(f"{what} too long")
    return x


def validate_argv(argv):
    if not isinstance(argv, list) or not argv:
        raise Invalid("argv must be a non-empty list")
    if len(argv) > MAX_ARGC:
        raise Invalid("too many arguments")
    total = 0
    for i, a in enumerate(argv):
        _str(a, f"argv[{i}]", MAX_ARG)
        if "\0" in a:
            raise Invalid(f"argv[{i}] contains a NUL byte")
        try:
            os.fsencode(a)
        except UnicodeError:
            raise Invalid(f"argv[{i}] is not encodable")
        total += len(a)
    if total > MAX_ARGV_TOTAL:
        raise Invalid("argv too long in total")
    if argv[0] == "":
        raise Invalid("empty command name")
    return list(argv)


def _int(x, what):
    if not isinstance(x, int) or isinstance(x, bool) or x < 0:
        raise Invalid(f"{what} must be a non-negative integer")
    return x


def validate_capability(cap):
    if not isinstance(cap, dict):
        raise Invalid("capability must be an object")
    kind = cap.get("kind")
    if kind == "network":
        if set(cap) != {"kind"}:
            raise Invalid("network capability takes no fields")
        return {"kind": "network"}
    if kind == "git":
        # Generic on purpose: the git broker's needs-approval shape is defined separately.
        # Required: op. Optional: any other field whose value is a string or a list of
        # strings (e.g. argv, summary, scope, details, paths_with_user_changes). Every
        # field is shown in the pane (escaped) and is part of the grant key.
        if len(cap) > MAX_GIT_FIELDS:
            raise Invalid("too many git capability fields")
        op = _str(cap.get("op"), "git op", 64)
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", op):
            raise Invalid("bad git op")
        out = {"kind": "git", "op": op}
        for k, v in cap.items():
            if k in ("kind", "op"):
                continue
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", k):
                raise Invalid("bad git capability field name")
            if isinstance(v, str):
                out[k] = _str(v, f"git {k}", MAX_GIT_STR)
            elif isinstance(v, list) and len(v) <= MAX_GIT_LIST:
                out[k] = [_str(x, f"git {k}[]", MAX_GIT_STR) for x in v]
            else:
                raise Invalid(f"git {k} must be a string or a list of strings")
        return out
    raise Invalid("unknown capability kind")


def validate_snapshot(s):
    """Validate a snapshot built by a broker (outside the sandbox). Unknown keys are
    refused, so an agent-supplied 'session' or anything else can't ride along."""
    if not isinstance(s, dict):
        raise Invalid("snapshot must be an object")
    allowed = {"v", "id", "argv", "cwd", "capability", "reason", "origin"}
    if not set(s) <= allowed or not {"v", "id", "argv", "cwd", "capability"} <= set(s):
        raise Invalid("snapshot has missing or unknown fields")
    if s["v"] != 1:
        raise Invalid("unsupported snapshot version")
    sid = _str(s["id"], "id", 64)
    if not re.fullmatch(r"[0-9a-f]{16,64}", sid):
        raise Invalid("bad id")
    cwd = s["cwd"]
    if not isinstance(cwd, dict) or set(cwd) != {"path", "dev", "ino"}:
        raise Invalid("cwd must have exactly path, dev, ino")
    cpath = _str(cwd["path"], "cwd path", MAX_PATH)
    if not cpath.startswith("/"):
        raise Invalid("cwd path must be absolute")
    out = {"v": 1, "id": sid, "argv": validate_argv(s["argv"]),
           "cwd": {"path": cpath, "dev": _int(cwd["dev"], "dev"), "ino": _int(cwd["ino"], "ino")},
           "capability": validate_capability(s["capability"])}
    if "reason" in s:
        out["reason"] = _str(s["reason"], "reason", MAX_REASON)
    if "origin" in s:
        out["origin"] = _str(s["origin"], "origin", 64)
    return out


def content_key(snap):
    """What a grant is about: exact argv + cwd (path, dev, ino) + capability. The id, the
    agent's reason and the origin label are NOT part of it."""
    return hashlib.sha256(canonical({"argv": snap["argv"], "cwd": snap["cwd"],
                                     "capability": snap["capability"]}).encode()).hexdigest()


# ---------------------------------------------------------------- display
# Hand-rolled (stdlib has no ANSI-C quoting): follows bash printf %q / coreutils
# `ls --quoting-style=shell-escape`: safe runs in '...', unsafe characters as $'\xNN'.
_SAFE_PLAIN = re.compile(r"[A-Za-z0-9_@%+=:,./-]+\Z")   # shlex.quote's no-quote set
_UNSAFE_CATS = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"}
_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
# Non-UTF-8 terminal: escape everything outside printable ASCII (UTF-8 bytes of letters
# could otherwise contain 0x80-0x9f, which an 8-bit terminal reads as C1 controls).
ASCII_ONLY = False
OUT_ENCODING = "utf-8"
G = {"cont": "\u2506", "dot": "\u00b7", "quote": "\u00bb"}


def set_ascii(on):
    global ASCII_ONLY, OUT_ENCODING
    ASCII_ONLY, OUT_ENCODING = bool(on), ("ascii" if on else "utf-8")
    G.update({"cont": "|", "dot": "*", "quote": ">"} if on else
             {"cont": "\u2506", "dot": "\u00b7", "quote": "\u00bb"})


def unsafe_char(ch, prev, ascii_only=False):
    """True for anything that must not reach the terminal raw: C0/C1 controls (incl. ESC,
    CR, DEL), format characters (bidi overrides/isolates U+202A-202E, U+2066-2069, LRM/RLM,
    zero-width U+200B-200D, U+2060, U+FEFF, tag characters), separators other than a plain
    space, unassigned and private-use code points, surrogates (raw non-UTF-8 bytes), and
    combining marks that would attach to the pane's own quote characters."""
    if ch == " ":
        return False
    if (ASCII_ONLY or ascii_only) and ord(ch) > 0x7e:
        return True
    cat = unicodedata.category(ch)
    if cat in _UNSAFE_CATS:
        return True
    if cat[0] == "M" and (prev is None or unicodedata.category(prev)[0] not in "LN"):
        return True
    return False


def _esc_char(ch):
    o = ord(ch)
    if ch in _NAMED:
        return _NAMED[ch]
    if 0xDC80 <= o <= 0xDCFF:      # surrogateescape: a raw byte that isn't valid UTF-8
        return "\\x%02x" % (o - 0xDC00)
    if o < 0x100:
        return "\\x%02x" % o
    if o < 0x10000:
        return "\\u%04x" % o
    return "\\U%08x" % o


def shell_quote_visible(s, ascii_only=False):
    """Shell-quote s so that it is unambiguous AND contains only printable characters."""
    if s == "":
        return "''"
    if _SAFE_PLAIN.match(s):
        return s
    out, run, prev = [], [], None
    ascii_only = ascii_only or ASCII_ONLY
    i = 0
    while i < len(s):
        ch = s[i]
        if unsafe_char(ch, prev, ascii_only):
            if run:
                out.append("'" + "".join(run) + "'"); run = []
            esc = []
            while i < len(s) and unsafe_char(s[i], prev, ascii_only):
                esc.append(_esc_char(s[i])); prev = s[i]; i += 1
            out.append("$'" + "".join(esc) + "'")
            continue
        if ch == "'":
            if run:
                out.append("'" + "".join(run) + "'"); run = []
            out.append("\\'")
        else:
            run.append(ch)
        prev = ch
        i += 1
    if run:
        out.append("'" + "".join(run) + "'")
    return "".join(out)


def text_visible(s):
    """Free text (agent's reason, git details): backslashes doubled, unsafe characters as
    \\xNN / \\uNNNN, so the result is one line of printable text."""
    out, prev = [], None
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif unsafe_char(ch, prev):
            out.append(_esc_char(ch))
        else:
            out.append(ch)
        prev = ch
    return "".join(out)


def cell_width(ch):
    """Conservative terminal width: East Asian wide/fullwidth/ambiguous count as 2, so
    wrapping happens early rather than late (a late wrap would let hostile text start a
    line on its own)."""
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F", "A") else 1


def wrap(first, cont, text, width):
    """Hard-wrap text (already escaped, printable) so every visual line starts with one of
    the pane's own prefixes and no line exceeds width columns."""
    cw_of = lambda t: sum(cell_width(c) for c in t)
    width = max(width, cw_of(cont) + 10)
    lines, cur, w = [], first, cw_of(first)
    for ch in text:
        cw = cell_width(ch)
        if w + cw > width:
            lines.append(cur)
            cur, w = cont, cw_of(cont)
        cur += ch
        w += cw
    lines.append(cur)
    return lines


def prose(first, cont, text, width):
    """Word-wrap the pane's OWN fixed text (never hostile text: that goes through wrap())."""
    import textwrap
    return textwrap.wrap(text, width=max(width, 40), initial_indent=first, subsequent_indent=cont)


def truncate(s, limit):
    """(head, omitted_count): head is at most `limit` characters of s."""
    if len(s) <= limit:
        return s, 0
    return s[:limit], len(s) - limit


class Style:
    def __init__(self, color):
        c = color
        self.head = "\x1b[1;7m" if c else ""
        self.warn = "\x1b[1;31m" if c else ""
        self.mark = "\x1b[7m" if c else ""
        self.dim = "\x1b[2m" if c else ""
        self.bold = "\x1b[1m" if c else ""
        self.off = "\x1b[0m" if c else ""


BASE_POLICY = ("it runs inside this session's sandbox, as the agent does: the same mounts and protections, "
               "read/write the project only, read-only system files, no access to the rest of your home "
               "directory, no model key, no capabilities; it is stopped when the session ends")

SCOPE = {
    "network": ("NETWORK for this command and anything it runs (scripts, package install hooks). "
                "It can read any file in the project and send it anywhere on the internet, and it "
                "can reach services on this computer (localhost ports, abstract sockets). Everything the agent "
                "can see in the sandbox is there too, including obl's model bridge socket; another local "
                "proxy on a localhost port would be reachable."),
    "git": ("A git operation that the obl git broker runs on your real repository, outside the "
            "sandbox, with hooks and filters off. The details below come partly from the agent."),
}

MAX_SHOW_ARGS = 24
MAX_SHOW_ARG_CHARS = 300
MAX_SHOW_TEXT = 300
MAX_SHOW_DETAIL_LINES = 20


def letter_scripts(s):
    """Scripts of the letters in s, from the first word of each letter's Unicode name
    (LATIN, CYRILLIC, GREEK, ARMENIAN, ...). Hand-rolled approximation: the stdlib has no
    Unicode Script property. Enough to flag lookalike mixes such as Latin + Cyrillic."""
    out = set()
    for ch in s:
        if unicodedata.category(ch)[0] == "L":
            name = unicodedata.name(ch, "")
            out.add(name.split(" ", 1)[0] if name else "UNKNOWN")
    return out


def nonascii_notes(s, indent, width, st, what="argument"):
    """Warning lines for text with non-ASCII characters (lookalike letters: Cyrillic 'с' in
    'сurl'): an ASCII-only note plus the ASCII-escaped form with code points. Mixed
    scripts get a stronger warning. Empty list for pure ASCII."""
    if all(ord(c) < 0x80 for c in s):
        return []
    scripts = letter_scripts(s)
    L = []
    if len(scripts) > 1:
        msg = (f"! MIXED SCRIPTS in this {what} ({' + '.join(sorted(scripts))[:60]}): "
               f"letters from different alphabets can look identical")
    else:
        msg = f"! this {what} contains non-ASCII characters (they may look like ASCII ones)"
    L += [st.warn + x + st.off for x in prose(indent, indent + "  ", msg, width)]
    head, omitted = truncate(s, MAX_SHOW_ARG_CHARS)
    L += wrap(f"{indent}  as code points: ", f"{indent}  {G['cont']} ", shell_quote_visible(head, ascii_only=True), width)
    return L


def render_request(snap, *, width=80, color=True, session="", queued=0, remaining=None,
                   full_file=None):
    """Lines (no trailing newline) describing one request. Only the pane's own text starts
    a line; hostile text is escaped, quoted, truncated with a marked note, and wrapped
    under a continuation prefix."""
    st = Style(color)
    L = []
    more = f"  [{queued} more waiting]" if queued else ""
    L.append(f"{st.head} obl approval request {snap['id'][:12]}  session {text_visible(session)[:40]}{more} {st.off}")
    L.append("The agent asks to run this command with an extra permission.")
    argv = snap["argv"]
    L.append(f"command ({len(argv)} argument{'s' if len(argv) != 1 else ''}, shell-quoted, one per line):")
    truncated_any = False
    for i, a in enumerate(argv[:MAX_SHOW_ARGS]):
        head, omitted = truncate(a, MAX_SHOW_ARG_CHARS)
        q = shell_quote_visible(head)
        label = f"  [{i}] "
        L += wrap(label, " " * len(label) + G["cont"] + " ", q, width)
        L += nonascii_notes(a, " " * len(label), width, st)
        if omitted:
            truncated_any = True
            L.append(f"{' ' * len(label)}{st.mark}[argument {i} truncated: {omitted} more characters not shown]{st.off}")
    if len(argv) > MAX_SHOW_ARGS:
        truncated_any = True
        L.append(f"  {st.mark}[{len(argv) - MAX_SHOW_ARGS} more arguments not shown]{st.off}")
    if truncated_any and full_file:
        L += wrap("  full request (escaped JSON): ", "    " + G["cont"] + " ", shell_quote_visible(full_file), width)
    cwd = snap["cwd"]
    L += wrap("directory: ", "           " + G["cont"] + " ", shell_quote_visible(cwd["path"]), width)
    L += nonascii_notes(cwd["path"], "           ", width, st, "path")
    L.append(f"           (device {cwd['dev']}, inode {cwd['ino']}; re-checked just before it runs,")
    L.append("            refused if it is no longer this exact directory)")
    cap = snap["capability"]
    kind = cap["kind"]
    if kind == "network":
        L.append(f"extra permission: {st.warn}NETWORK{st.off}")
    else:
        L.append(f"extra permission: {st.warn}GIT OPERATION {text_visible(cap['op'])}{st.off}")
    L += prose("  ", "  ", SCOPE[kind], width)
    if kind == "git":
        for k in sorted(k for k in cap if k not in ("kind", "op")):
            v = cap[k]
            items = v if isinstance(v, list) else [v]
            L.append(f"  {text_visible(k)}:")
            for j, item in enumerate(items[:MAX_SHOW_DETAIL_LINES]):
                head, omitted = truncate(item, MAX_SHOW_TEXT)
                L += wrap("    " + G["dot"] + " ", "      " + G["cont"] + " ", text_visible(head), width)
                L += nonascii_notes(item, "      ", width, st, "value")
                if omitted:
                    L.append(f"      {st.mark}[truncated: {omitted} more characters]{st.off}")
            if len(items) > MAX_SHOW_DETAIL_LINES:
                L.append(f"      {st.mark}[{len(items) - MAX_SHOW_DETAIL_LINES} more lines not shown]{st.off}")
    if snap.get("reason"):
        head, omitted = truncate(snap["reason"], MAX_SHOW_TEXT)
        L.append("agent's reason (untrusted, written by the agent):")
        L += wrap("  " + G["quote"] + " ", "  " + G["cont"] + " ", text_visible(head), width)
        if omitted:
            L.append(f"  {st.mark}[reason truncated: {omitted} more characters]{st.off}")
    L += [st.dim + x + st.off for x in prose("if allowed: ", "  ", BASE_POLICY, width)]
    if remaining is not None:
        L.append(f"expires in {int(remaining)} s; no answer = deny")
    return L


PROMPT_WAIT = "(keys are ignored for half a second)"
PROMPT_KEYS = ("[y] allow once   [s] allow for this obl session   [n] deny")
ONCE_NOTE = ("[y] = this request, once; the scripts and programs it runs are used as they are at "
             "run time (they may have changed since you approved)")
SESSION_NOTE = ("[s] = this exact argv, in this exact directory, with this permission, runs again "
                "without asking until obl exits; it covers any code this command runs, as it is "
                "at run time (a script it starts may have changed by then)")


# ---------------------------------------------------------------- servers
import socketserver, threading  # noqa: E402


class CappedServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Thread-per-connection unix server with a hard cap on handler threads: over the cap
    the connection gets `busy_msg` and is closed at once (no thread is started), so a
    flood can't exhaust threads or tasks. The request isn't read then, so a client's send
    may fail with EPIPE; clients must ignore that and read the answer, which is queued."""
    daemon_threads = True
    block_on_close = False

    def __init__(self, path, handler, max_threads, busy_msg, on_busy=None):
        self.slots = threading.BoundedSemaphore(max_threads)
        self.busy_msg, self.on_busy = busy_msg, on_busy
        super().__init__(path, handler)

    def get_request(self):
        r, _ = super().get_request()
        return r, ("peer", 0)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(0.2)
                send_msg(request, self.busy_msg)
            except OSError:
                pass
            self.shutdown_request(request)
            if self.on_busy:
                self.on_busy()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()
