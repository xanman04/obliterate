#!/usr/bin/env python3
"""obl approval service (runs OUTSIDE the sandbox, one per launcher session).

Two unix sockets in a private 0700 directory that is NOT mounted into the sandbox:
  request.sock  brokers (git broker, escalation broker; host processes) submit
                immutable request snapshots and wait for the decision
  pane.sock     the `obl approve` pane attaches here (one pane at a time)
Both accept only same-user peers in the host PID namespace and never a process of the
sandbox's PID namespace (SO_PEERCRED + SO_PEERPIDFD, bwrap --info-fd for the sandbox).

Decisions: once (this snapshot), session (exact argv + cwd + capability, until this
service exits; the session id is the launcher's, never the agent's), deny, timeout
(= deny). No prefix or glob matching anywhere.

Flood control: at most --max-pending distinct requests wait; a token bucket limits new
prompts; an identical request already waiting is refused at once; refusals are counted
and shown in the pane as one summary line; at most one notification is open.
Bounded: handler threads are capped (over the cap a connection gets "busy" and is
closed), every loop has a timeout, and the service has a fixed --lifetime.

Protocol (JSON lines):
  broker -> {"op":"request","snapshot":{...}}   <- {"decision":..., "key":..., "id":..., "reason":...}
  pane   -> {"op":"pane","v":1}                 <- {"type":"hello",...}
  service -> pane {"type":"request"|"expired"|"resolved"|"info", ...}
  pane -> {"type":"decision","id":...,"decision":"once"|"session"|"deny"}
"""
import argparse, collections, json, os, secrets, select, shutil, socket, socketserver, subprocess
import signal, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import approval_common as C  # noqa: E402

A = None
lock = threading.Condition()
STOP = threading.Event()


def log(**kw):
    kw["t"] = round(time.time(), 3)
    C.append_log(A.log, kw)


class Pending:
    def __init__(self, snap, key):
        self.snap, self.key, self.id = snap, key, snap["id"]
        self.created = time.monotonic()
        self.deadline = self.created + A.timeout
        self.shown_at = None
        self.decision = None
        self.waiting = True          # the broker connection is still there


class State:
    def __init__(self):
        self.pending = collections.OrderedDict()   # key -> Pending (undecided only)
        self.current = None                        # Pending shown in the pane
        self.pane = None                           # token of the attached pane
        self.grants = set()                        # content keys granted for this session
        self.suppressed = collections.Counter()    # refusals not yet reported to the pane
        self.info = collections.deque(maxlen=50)   # one-line notes for the pane
        self.tokens = float(A.burst)
        self.refill_at = time.monotonic()
        self.notify_open = False
        self.notify_busy = False
        self.last_notify = -1e9


S = None


def take_token():
    now = time.monotonic()
    S.tokens = min(float(A.burst), S.tokens + (now - S.refill_at) / A.refill)
    S.refill_at = now
    if S.tokens >= 1:
        S.tokens -= 1
        return True
    return False


def decide(p, decision):
    """Under lock. Records the decision once; later calls are ignored."""
    if p.decision is not None:
        return False
    p.decision = decision
    S.pending.pop(p.key, None)
    try:   # keep at most --max-pending request files
        os.unlink(os.path.join(A.requests_dir, p.id + ".json"))
    except OSError:
        pass
    if decision == "session":
        S.grants.add(p.key)
    log(ev="decision", id=p.id, key=p.key, decision=decision, kind=p.snap["capability"]["kind"],
        argv0=C.text_visible(p.snap["argv"][0])[:80])
    lock.notify_all()
    if not S.pending:
        resolve_notification()
    return True


# ---------------------------------------------------------------- notification (never an approval path)
# An optional command from the user's config.toml, run with a fixed argv (never built from request
# data). What a request would otherwise only show in the pane goes to it in the environment:
# OBL_NOTIFY_EVENT (waiting | resolved), OBL_NOTIFY_TITLE, OBL_NOTIFY_DETAILS. The text is escaped and
# names the capability, the program's base name and the argument count, nothing else of the request.
def run_notify(argv, event, title, details):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "OBL_NOTIFY_EVENT": event, "OBL_NOTIFY_TITLE": title,
           "OBL_NOTIFY_DETAILS": details}
    for k in ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    r = subprocess.run(argv, capture_output=True, timeout=5, stdin=subprocess.DEVNULL, env=env, cwd="/")
    return r.returncode


def maybe_notify(p):
    """Under lock. One open notice at most, and at most one new one per --notify-interval."""
    now = time.monotonic()
    if not A.notify or S.notify_open or S.notify_busy or now - S.last_notify < A.notify_interval:
        return
    S.notify_busy, S.last_notify = True, now
    cap = p.snap["capability"]["kind"]
    argv0 = C.text_visible(os.path.basename(p.snap["argv"][0]))[:60]
    title = f"obl: approval waiting ({cap}) - answer in the obl approve pane"
    details = (f"session {A.session}: the agent asks to run {argv0} ({len(p.snap['argv'])} args) "
               f"with extra permission: {cap}. This is only a notice: approve or deny in the "
               f"`obl approve` pane. No answer within {int(A.timeout)} s = deny.")

    def run():
        ok = False
        try:
            rc = run_notify(A.notify, "waiting", title, details)
            ok = rc == 0
            log(ev="notify", rc=rc)
        except (OSError, subprocess.SubprocessError) as e:
            log(ev="notify-failed", err=e.__class__.__name__)
        with lock:
            S.notify_busy = False
            S.notify_open = ok
            if ok and not S.pending:
                resolve_notification()

    threading.Thread(target=run, daemon=True).start()


def resolve_notification():
    """Under lock."""
    if not S.notify_open:
        return
    S.notify_open = False
    if not A.notify_resolved:
        return

    def run():
        try:
            run_notify(A.notify_resolved, "resolved", "obl: approval handled", "handled in the obl approve pane")
            log(ev="notify-resolved")
        except (OSError, subprocess.SubprocessError) as e:
            log(ev="notify-resolve-failed", err=e.__class__.__name__)

    threading.Thread(target=run, daemon=True).start()


def argv_option(text):
    """--notify / --notify-resolved: a JSON list of strings, first one an absolute path."""
    try:
        v = json.loads(text)
    except ValueError:
        v = None
    if not (isinstance(v, list) and v and all(isinstance(x, str) and x and "\0" not in x for x in v)
            and v[0].startswith("/")):
        raise argparse.ArgumentTypeError("must be a JSON list of strings whose first item is an absolute path")
    return v


# ---------------------------------------------------------------- servers
def on_busy():
    with lock:
        S.suppressed["busy"] += 1


BUSY = {"decision": "refused", "type": "refused", "reason": "busy"}


def refuse(sock, reason, **extra):
    try:
        C.send_msg(sock, dict(decision="refused", type="refused", reason=reason, **extra))
    except OSError:
        pass


class RequestHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        try:
            pid = C.check_host_peer(sock, A.sandbox_info)
        except (C.PeerRefused, OSError) as e:
            log(ev="refused-broker-peer", why=str(e))
            return refuse(sock, f"peer refused: {e}")
        rd = C.LineReader(sock)
        try:
            msg = rd.read_one(5)
            if not isinstance(msg, dict) or msg.get("op") != "request" or set(msg) != {"op", "snapshot"}:
                raise C.Invalid("expected {op: request, snapshot}")
            snap = C.validate_snapshot(msg["snapshot"])
        except (C.Invalid, UnicodeDecodeError, OSError) as e:
            log(ev="refused-request", peer=pid, why=str(e))
            return refuse(sock, f"invalid request: {e}")
        key = C.content_key(snap)
        with lock:
            if key in S.grants:
                S.info.append(("auto", f"allowed by session grant: {snap['argv'][0][:60]} "
                                       f"({snap['capability']['kind']})"))
                log(ev="decision", id=snap["id"], key=key, decision="session-grant",
                    kind=snap["capability"]["kind"], argv0=C.text_visible(snap["argv"][0])[:80])
                lock.notify_all()
                return C.send_msg(sock, {"decision": "session-grant", "key": key, "id": snap["id"]})
            if key in S.pending:
                S.suppressed["duplicate"] += 1
                return refuse(sock, "an identical request is already waiting for the user", key=key)
            if len(S.pending) >= A.max_pending:
                S.suppressed["queue full"] += 1
                return refuse(sock, "too many requests are waiting for the user (queue full)", key=key)
            if not take_token():
                S.suppressed["rate limit"] += 1
                return refuse(sock, "too many approval requests (rate limit)", key=key)
            p = Pending(snap, key)
            S.pending[key] = p
            try:
                os.makedirs(A.requests_dir, mode=0o700, exist_ok=True)
                with open(os.path.join(A.requests_dir, p.id + ".json"), "x") as f:
                    f.write(json.dumps(snap, indent=1, ensure_ascii=True))
            except OSError:
                pass
            log(ev="queued", id=p.id, key=key, peer=pid, kind=snap["capability"]["kind"])
            maybe_notify(p)
            lock.notify_all()
        # wait for the decision; notice if the broker goes away (agent killed)
        while True:
            with lock:
                if p.decision is not None:
                    break
                if time.monotonic() >= p.deadline:
                    decide(p, "timeout")
                    break
            r, _, _ = select.select([sock], [], [], 0.25)
            if r:
                try:
                    data = sock.recv(4096)
                except OSError:
                    data = b""
                if not data:
                    with lock:
                        p.waiting = False
                        decide(p, "withdrawn")
                    return
        try:
            C.send_msg(sock, {"decision": p.decision, "key": key, "id": p.id})
        except OSError:
            pass


class PaneHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        try:
            pid = C.check_host_peer(sock, A.sandbox_info)
        except (C.PeerRefused, OSError) as e:
            log(ev="refused-pane-peer", why=str(e))
            return refuse(sock, f"peer refused: {e}")
        rd = C.LineReader(sock, limit=4096)
        try:
            hello = rd.read_one(5)
        except (C.Invalid, UnicodeDecodeError, OSError):
            hello = None
        if hello != {"op": "pane", "v": 1}:
            return refuse(sock, "expected pane hello")
        token = object()
        with lock:
            if S.pane is not None:
                log(ev="refused-pane", peer=pid, why="another pane attached")
                return refuse(sock, "another obl approve pane is already attached to this session")
            S.pane = token
        log(ev="pane-attached", peer=pid)
        sock.settimeout(5)   # a pane that stops reading is dropped, not waited on forever
        try:
            C.send_msg(sock, {"type": "hello", "session": A.session, "timeout": A.timeout,
                              "guard": C.GUARD_SECONDS})
            self.loop(sock, rd)
        except (OSError, C.Invalid, UnicodeDecodeError) as e:
            log(ev="pane-error", err=e.__class__.__name__)
        finally:
            with lock:
                S.pane = None
                if S.current is not None and S.current.decision is None:
                    S.current.shown_at = None      # back to the queue, keeps its deadline
                S.current = None
            log(ev="pane-detached")

    def loop(self, sock, rd):
        last_summary = 0.0
        while not STOP.is_set():
            out = []
            with lock:
                cur = S.current
                if cur is not None and cur.decision is not None:
                    out.append({"type": "expired" if cur.decision in ("timeout", "withdrawn") else "resolved",
                                "id": cur.id, "decision": cur.decision})
                    S.current = cur = None
                if cur is None:
                    nxt = next((p for p in S.pending.values() if p.decision is None), None)
                    if nxt is not None:
                        S.current = cur = nxt
                        nxt.shown_at = time.monotonic()
                        out.append({"type": "request", "id": nxt.id, "snapshot": nxt.snap,
                                    "remaining": max(0, round(nxt.deadline - time.monotonic())),
                                    "queued": len(S.pending) - 1, "session": A.session,
                                    "file": os.path.join(A.requests_dir, nxt.id + ".json")})
                while S.info:
                    kind, text = S.info.popleft()
                    out.append({"type": "info", "text": text})
                if S.suppressed and time.monotonic() - last_summary >= 2:
                    parts = ", ".join(f"{n} {why}" for why, n in sorted(S.suppressed.items()))
                    out.append({"type": "info", "text": f"refused without asking you: {parts}"})
                    log(ev="suppressed", counts=dict(S.suppressed))
                    S.suppressed.clear()
                    last_summary = time.monotonic()
            for m in out:
                C.send_msg(sock, m)
            r, _, _ = select.select([sock], [], [], 0.2)
            if r and not rd.fill():
                return
            while True:
                m = rd.next()
                if m is None:
                    break
                self.on_decision(sock, m)

    def on_decision(self, sock, m):
        ok = (isinstance(m, dict) and m.get("type") == "decision" and set(m) == {"type", "id", "decision"}
              and m.get("decision") in ("once", "session", "deny"))
        with lock:
            cur = S.current
            if not ok:
                why = "malformed message"
            elif cur is None or m["id"] != cur.id or cur.decision is not None:
                why = "not the request currently shown"
            elif cur.shown_at is None or time.monotonic() - cur.shown_at < C.GUARD_SECONDS:
                why = "too early (keys are ignored for half a second after a request appears)"
            else:
                decide(cur, m["decision"])
                return   # the loop sends "resolved"
        log(ev="pane-decision-ignored", why=why)
        C.send_msg(sock, {"type": "ignored", "id": m.get("id") if isinstance(m, dict) else None, "why": why})


def ticker():
    """Times out requests nobody answered (shown or not). Bounded by STOP."""
    while not STOP.wait(0.2):
        now = time.monotonic()
        with lock:
            for p in list(S.pending.values()):
                if p.decision is None and now >= p.deadline:
                    decide(p, "timeout")


def make_private_dir(path):
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        sys.exit(f"obl approval: {path} already exists (stale session?); refusing to reuse it")
    C.check_private_dir(path)


def main():
    global A, S
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="private socket dir (created 0700; default $XDG_RUNTIME_DIR/obl-approve-SESSION)")
    ap.add_argument("--session", required=True, help="launcher-assigned session id")
    ap.add_argument("--sandbox-info", help="bwrap --info-fd output of this session's sandbox")
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--max-pending", type=int, default=8)
    ap.add_argument("--burst", type=int, default=6)
    ap.add_argument("--refill", type=float, default=5.0, help="seconds per new prompt token")
    ap.add_argument("--max-threads", type=int, default=24)
    ap.add_argument("--notify", type=argv_option, help="JSON argv of the command run when a request waits (off by default)")
    ap.add_argument("--notify-resolved", type=argv_option, help="JSON argv run once nothing waits any more")
    ap.add_argument("--notify-interval", type=float, default=30)
    ap.add_argument("--log", required=True)
    ap.add_argument("--lifetime", type=float, default=86400)
    A = ap.parse_args()
    os.umask(0o077)   # log, request files and sockets: owner only
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    if not A.session or len(A.session) > 64 or not all(c.isalnum() or c in "-_." for c in A.session):
        sys.exit("obl approval: bad --session")
    if not A.dir:
        rt = os.environ.get("XDG_RUNTIME_DIR")
        if not rt:
            sys.exit("obl approval: XDG_RUNTIME_DIR unset and no --dir")
        A.dir = os.path.join(rt, f"obl-approve-{A.session}")
    A.dir = os.path.abspath(A.dir)
    make_private_dir(A.dir)
    A.requests_dir = os.path.join(A.dir, "requests")
    S = State()
    srv_req = C.CappedServer(os.path.join(A.dir, "request.sock"), RequestHandler, A.max_threads, BUSY, on_busy)
    srv_pane = C.CappedServer(os.path.join(A.dir, "pane.sock"), PaneHandler, 2, BUSY)
    for s in (srv_req, srv_pane):
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    threading.Thread(target=ticker, daemon=True).start()
    log(ev="ready", session=A.session, dir=A.dir)
    print(f"approval service ready {A.dir}", flush=True)
    try:
        STOP.wait(A.lifetime)
    except KeyboardInterrupt:
        pass
    STOP.set()
    with lock:
        for p in list(S.pending.values()):
            decide(p, "timeout")
    time.sleep(0.3)
    for s in (srv_req, srv_pane):
        s.server_close()
    shutil.rmtree(A.dir, ignore_errors=True)


if __name__ == "__main__":
    main()
