#!/usr/bin/env python3
"""The one broker socket the sandbox sees (runs OUTSIDE the sandbox). Joins two existing, separately tested parts behind
/run/obl/broker.sock without changing them (docs/approvals.md):

  {"argv": [...], "cwd": ...}        -> prototypes/sandbox/broker-git.py (agent commits on obl/<session>)
  {"op": "escalate", ...}            -> prototypes/sandbox/approval/escalation-broker.py (ask the user, then run
                                        the command inside this session's sandbox, with the host's network)

Every connection passes approval_common.check_sandbox_peer: only processes in this session's sandbox are served.
Exits when the launcher goes away (EOF on stdin)."""
import argparse
import importlib.util
import os
import signal
import socketserver
import sys
import threading
import time
from pathlib import Path

SANDBOX = Path(__file__).resolve().parent.parent / "prototypes" / "sandbox"
sys.path[:0] = [str(SANDBOX), str(SANDBOX / "approval")]
import approval_client as AC  # noqa: E402
import approval_common as C  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


G = load("obl_git_broker", SANDBOX / "broker-git.py")
E = load("obl_escalation_broker", SANDBOX / "approval" / "escalation-broker.py")


def escalate(req):
    """Same steps and replies as escalation-broker.py's Handler."""
    snap = E.build_snapshot(req)
    ident = C.sandbox_identity(E.A.sandbox_info)
    if ident is None:
        raise E.Refused("the session sandbox is not running")
    d = AC.request_approval(E.A.approval_sock, snap, E.A.approval_wait)
    decision = d.get("decision")
    if AC.approved(d, snap):
        rc, out, verdict = E.execute(snap, ident)
    elif decision in ("deny", "withdrawn"):
        rc, out, verdict = 126, "denied by user\n", "denied"
    elif decision == "timeout":
        rc, out, verdict = 126, "denied by user (no answer before the timeout; timeout = deny)\n", "denied"
    else:
        rc, out, verdict = 126, f"obl: approval refused: {C.text_visible(str(d.get('reason') or decision))}\n", "refused"
    return {"rc": rc, "out": out, "verdict": verdict}


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        pid, op, argv = None, None, None
        try:
            pid = C.check_sandbox_peer(self.request, E.A.sandbox_info)
            req = C.LineReader(self.request).read_one(10)
            if not isinstance(req, dict):
                raise G.Refused("malformed request")
            argv = req.get("argv")
            if "op" in req:
                op = "escalate"
                r = escalate(req)
            else:
                op = "git"
                if not isinstance(argv, list):
                    raise G.Refused("malformed request")
                cwd = req.get("cwd")
                r = G.handle_request([str(x) for x in argv], cwd if isinstance(cwd, str) else None)
        except (G.Refused, E.Refused, C.PeerRefused, C.Invalid, UnicodeDecodeError) as e:
            r = {"rc": 126, "out": f"obl broker refused: {e}\n", "status": "refused", "verdict": "refused"}
        except Exception as e:  # never take the broker down on one request
            r = {"rc": 126, "out": f"obl broker error: {type(e).__name__}\n", "status": "error", "verdict": "error"}
        C.append_log(E.A.log, {"t": round(time.time(), 3), "peer": pid, "op": op, "rc": r["rc"],
                               "verdict": r.get("verdict") or r.get("status"),
                               "argv": [str(x)[:200] for x in argv[:20]] if isinstance(argv, list) else None})
        try:
            C.send_msg(self.request, r)
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    for n in ("sock", "project", "session", "state-dir", "sandbox-info", "approval-sock", "log"):
        ap.add_argument("--" + n, required=True)
    ap.add_argument("--approval-wait", type=float, default=135)
    ap.add_argument("--exec-timeout", type=float, default=600)
    ap.add_argument("--max-output", type=int, default=262144)
    A = ap.parse_args()
    os.umask(0o077)
    if not G.yama_ok("/proc/sys/kernel/yama/ptrace_scope"):
        sys.exit("kernel.yama.ptrace_scope is missing or 0: processes in the sandbox could take over the engine (fail closed)")
    G.setup(A.project, A.session, A.state_dir, masked=A.sandbox_info + ".masked")
    A.yama = "/proc/sys/kernel/yama/ptrace_scope"
    E.A, E.ROOT = A, G.ROOT
    E.ROOTFD = os.open(E.ROOT, C.DIRFLAGS)
    busy = {"rc": 126, "out": "obl broker: busy (too many requests in flight)\n", "status": "error", "verdict": "refused"}
    srv = C.CappedServer(A.sock, Handler, 16, busy)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    print("ready", flush=True)
    while os.read(0, 4096):                # the launcher holds the other end; EOF = it is gone
        pass
    os._exit(0)


if __name__ == "__main__":
    main()
