#!/usr/bin/env python3
"""Escalation broker, approval part (runs OUTSIDE the sandbox).

The sandbox-facing end of "run this command with network access". Inside a session it is part
of launcher/broker.py, behind /run/obl/broker.sock; standalone it has its own socket that
obl-sandbox-run bind-mounts with --broker.

  sandbox -> {"op":"escalate","argv":[...],"cwd":"dir","capability":{"kind":"network"},"reason":"..."}
          <- {"rc":int,"out":str,"verdict":"ran"|"denied"|"refused"|...}

Steps:
 1. Caller must be a process of THIS sandbox (SO_PEERCRED/SO_PEERPIDFD + PID namespace
    from bwrap --info-fd, the git broker's rule). Fails closed when Yama ptrace_scope < 1.
    The sandbox's identity (pid, start time, PID namespace) is recorded at that moment.
 2. The request becomes an immutable snapshot: argv as given, cwd resolved beneath the
    project with descriptors (O_NOFOLLOW per component, no '..') and recorded as
    (path, dev, inode). Only the network capability is accepted: write access outside the
    project is refused here, before anyone is asked, with a message for the agent.
 3. The snapshot goes to the approval service (request.sock; the sandbox cannot reach it)
    and the broker waits for the user's decision in the `obl approve` pane.
 4. Approved: cwd re-resolved with descriptors and compared with the recorded (dev, inode)
    -> refused if different. Then enter.py runs exactly this snapshot INSIDE the running session
    sandbox, keeping the host's network namespace (see enter.py for what that guarantees: same
    mounts and watcher as the session, killed with the sandbox, no capabilities, fixed
    environment, cwd re-verified). Output goes back to the agent. Denied: "denied by user".
    Timeout counts as deny.
 Git capabilities are not accepted here: the git broker builds those snapshots itself.

Bounded: handler threads capped, request read timeout, one approved command at a time,
per-command timeout (the helper kills the command's session and everything it left with the
host network), output cap, fixed --lifetime.
"""
import argparse, json, os, select, signal, socketserver, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import approval_common as C  # noqa: E402
import approval_client as AC  # noqa: E402

A = None
ROOT = None
ROOTFD = None
EXEC_LOCK = threading.Lock()
ENTER = os.path.join(os.path.dirname(os.path.realpath(__file__)), "enter.py")
PYTHON = "/usr/bin/python3"
NO_WRITE = ("obl: approvals to write outside the project are not supported. Ask the user to do that step themselves, "
            "or work inside the project. Network access can still be requested.")


class Refused(Exception):
    pass


def log(**kw):
    kw["t"] = round(time.time(), 3)
    C.append_log(A.log, kw)


def resolve_cwd(path):
    comps = C.rel_components(ROOT, path)
    try:
        fd = C.open_beneath(ROOTFD, comps)
    except OSError as e:
        raise Refused(f"working directory not usable ({e.strerror}; symlinks are not followed)")
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    return {"path": ROOT + ("/" + "/".join(comps) if comps else ""), "dev": st.st_dev, "ino": st.st_ino}


def build_snapshot(req):
    if not isinstance(req, dict) or req.get("op") != "escalate":
        raise Refused("expected op escalate")
    if not set(req) <= {"op", "argv", "cwd", "capability", "reason"}:
        raise Refused("unknown fields in request")
    try:
        argv = C.validate_argv(req.get("argv"))
    except C.Invalid as e:
        raise Refused(str(e))
    try:
        cwd = resolve_cwd(req.get("cwd") or ROOT)
    except C.Invalid as e:
        raise Refused(str(e))
    cap = req.get("capability")
    if not isinstance(cap, dict):
        raise Refused("capability missing")
    if cap.get("kind") == "network" and set(cap) == {"kind"}:
        capability = {"kind": "network"}
    elif cap.get("kind") == "write":
        raise Refused(NO_WRITE.removeprefix("obl: "))
    elif cap.get("kind") == "git":
        raise Refused("git operations are requested through the git broker, not here")
    else:
        raise Refused("unknown capability")
    reason = req.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise Refused("reason must be text")
    try:
        return AC.new_snapshot(argv, cwd, capability, reason=reason, origin="escalation-broker")
    except C.Invalid as e:
        raise Refused(str(e))


def command_env():
    """The fixed environment of an approved command: what the session sandbox gives its own
    processes (obl-sandbox-run's allowlist), without the shim directory and the model bridge.
    HOME is the one the sandbox creates, taken as given and not resolved."""
    env = {"PATH": "/usr/local/bin:/usr/bin", "HOME": os.environ.get("HOME") or "/nonexistent", "USER": os.environ.get("USER", ""),
           "LOGNAME": os.environ.get("LOGNAME", ""), "LANG": "C.UTF-8", "TERM": "dumb", "TMPDIR": "/tmp",
           "OBL_SANDBOX": "1", "XDG_CACHE_HOME": "/tmp/xdg-cache", "NO_PROXY": "*",
           "OBL_DISABLE_PROJECT_CONFIG_DIRS": "1"}
    return {k: v for k, v in env.items() if v}


def run_helper(spec, timeout, limit):
    """Run enter.py; keep the last `limit` bytes of output. At the deadline the helper gets SIGTERM
    (it kills the command's session and everything the command left with the host network) and,
    if it does not finish in 10 s, its whole group is killed. Returns (rc, text, timed_out, status)."""
    sr, sw = os.pipe2(os.O_CLOEXEC)
    spec = dict(spec, status_fd=sw, parent=os.getpid())
    try:
        p = subprocess.Popen([PYTHON, "-I", "-S", ENTER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env={"LANG": "C.UTF-8"}, cwd="/", pass_fds=(sw,),
                             start_new_session=True)
    finally:
        os.close(sw)
    payload = json.dumps(spec).encode()

    def feed():
        try:
            p.stdin.write(payload)
            p.stdin.close()
        except OSError:
            pass
    threading.Thread(target=feed, daemon=True).start()
    buf, total, timed_out, hard = bytearray(), 0, False, None
    end = time.monotonic() + timeout
    os.set_blocking(p.stdout.fileno(), False)

    def pull():
        nonlocal total
        while True:
            try:
                chunk = os.read(p.stdout.fileno(), 65536)
            except BlockingIOError:
                return True
            except OSError:
                return False
            if not chunk:
                return False
            total += len(chunk)
            buf.extend(chunk)
            if len(buf) > limit:
                del buf[:len(buf) - limit]
    try:
        while p.poll() is None:
            now = time.monotonic()
            if now >= end and not timed_out:
                timed_out, hard = True, now + 10
                try:
                    p.send_signal(signal.SIGTERM)
                except ProcessLookupError:
                    pass
            if hard is not None and now >= hard:
                break
            select.select([p.stdout], [], [], 0.5)
            pull()
    finally:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        rc = p.wait(10)
        pull()
        p.stdout.close()
    try:
        raw = os.read(sr, 65536) if select.select([sr], [], [], 0)[0] else b""
    finally:
        os.close(sr)
    try:
        status = json.loads(raw.split(b"\n")[0])
    except ValueError:
        status = None
    text = buf.decode("utf-8", "replace")
    if total > len(buf):
        text = f"[obl: output truncated, first {total - len(buf)} bytes omitted]\n" + text
    if timed_out:
        text += f"\n[obl: approved command killed after {int(timeout)} s]\n"
    return rc, text, timed_out, status


def execute(snap, ident):
    """Run the approved snapshot inside the session sandbox that made the request (`ident`)."""
    cwd = snap["cwd"]
    with EXEC_LOCK:   # one approved command at a time
        try:
            now = resolve_cwd(cwd["path"])
        except (Refused, C.Invalid):
            now = None
        if now is None or (now["dev"], now["ino"]) != (cwd["dev"], cwd["ino"]) or now["path"] != cwd["path"]:
            return 126, "obl: refused: working directory changed since approval; not run\n", "refused-cwd"
        if not yama_ok():
            return 126, YAMA_MSG, "refused-yama"
        spec = {"info": A.sandbox_info, "pid": ident["pid"], "start": ident["start"], "pidns": ident["pidns"],
                "cwd": cwd, "argv": snap["argv"], "env": command_env(), "umask": 0o077}
        rc, out, _, status = run_helper(spec, A.exec_timeout, A.max_output)
        if status is None:
            return 126, out + "[obl: the helper ended without a result; the command may not have run]\n", "error"
        if status.get("verdict") == "refused":
            why = str(status.get("note") or "")
            return 126, out, "refused-cwd" if "working directory" in why else "refused-enter"
        return rc, out, "ran"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        pid, snap, decision = None, None, None
        try:
            pid = C.check_sandbox_peer(sock, A.sandbox_info)
            req = C.LineReader(sock).read_one(10)
            if req is None:
                raise Refused("no request")
            snap = build_snapshot(req)
            ident = C.sandbox_identity(A.sandbox_info)
            if ident is None:
                raise Refused("the session sandbox is not running")
            d = AC.request_approval(A.approval_sock, snap, A.approval_wait)
            decision = d.get("decision")
            if AC.approved(d, snap):
                rc, out, verdict = execute(snap, ident)
            elif decision in ("deny", "withdrawn"):
                rc, out, verdict = 126, "denied by user\n", "denied"
            elif decision == "timeout":
                rc, out, verdict = 126, "denied by user (no answer before the timeout; timeout = deny)\n", "denied"
            else:
                why = C.text_visible(str(d.get("reason") or decision))
                rc, out, verdict = 126, f"obl: approval refused: {why}\n", "refused"
        except C.PeerRefused as e:
            rc, out, verdict = 126, f"obl broker refused: {e}\n", "refused"
        except (Refused, C.Invalid, UnicodeDecodeError) as e:
            rc, out, verdict = 126, f"obl broker refused: {e}\n", "refused"
        except OSError as e:
            rc, out, verdict = 126, f"obl broker error: {e.__class__.__name__}\n", "error"
        log(peer=pid, id=snap and snap["id"], key=snap and C.content_key(snap),
            kind=snap and snap["capability"]["kind"], decision=decision, verdict=verdict, rc=rc)
        try:
            C.send_msg(sock, {"rc": rc, "out": out, "verdict": verdict})
        except OSError:
            pass


YAMA_MSG = ("obl: refused: kernel.yama.ptrace_scope is 0, so a process in the sandbox could attach to the approved "
            "command. Set it to 1 or higher to use approvals; not run\n")


YAMA_PATH = "/proc/sys/kernel/yama/ptrace_scope"     # tests point it elsewhere after importing; no command-line switch


def yama_ok(path=None):
    path = path or YAMA_PATH
    try:
        return int(open(path).read().strip()) >= 1
    except (OSError, ValueError):
        return False


def main():
    global A, ROOT, ROOTFD
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", required=True, help="sandbox-facing socket (bind-mount into the sandbox)")
    ap.add_argument("--project", required=True)
    ap.add_argument("--sandbox-info", required=True, help="bwrap --info-fd output; serve only that sandbox")
    ap.add_argument("--approval-sock", required=True, help="approval service request.sock")
    ap.add_argument("--approval-wait", type=float, default=135, help="max wait for a decision (service timeout + margin)")
    ap.add_argument("--exec-timeout", type=float, default=600)
    ap.add_argument("--max-output", type=int, default=262144)
    ap.add_argument("--max-threads", type=int, default=8)
    ap.add_argument("--log", required=True)
    ap.add_argument("--lifetime", type=float, default=86400)
    A = ap.parse_args()
    os.umask(0o077)
    if not yama_ok():
        sys.exit("obl escalation broker: Yama ptrace_scope is missing or < 1; refusing to run (fail closed)")
    ROOT = os.path.realpath(A.project)
    ROOTFD = os.open(ROOT, C.DIRFLAGS)
    try:
        os.unlink(A.sock)
    except FileNotFoundError:
        pass
    busy = {"rc": 126, "out": "obl broker: busy (too many escalation requests in flight)\n", "verdict": "refused"}
    srv = C.CappedServer(A.sock, Handler, A.max_threads, busy)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    print("escalation broker ready", flush=True)
    stop.wait(A.lifetime)
    srv.server_close()


if __name__ == "__main__":
    main()
