"""Client side of the approval service, for brokers running OUTSIDE the sandbox
(the escalation broker here; the git broker once integrated).

    from approval_client import new_snapshot, request_approval
    snap = new_snapshot(argv, cwd_info, capability, reason=..., origin="git-broker")
    d = request_approval("/run/user/1000/obl-approve-SID/request.sock", snap, wait=130)
    if approved(d, snap): ... run exactly `snap` ...

Fails closed: any error, malformed reply or a reply whose content key does not match
the snapshot that was sent counts as a refusal.
"""
import os, secrets, socket

import approval_common as C

APPROVED = ("once", "session", "session-grant")


def new_snapshot(argv, cwd, capability, reason=None, origin=None):
    """cwd = {"path", "dev", "ino"} as resolved by the caller with descriptors.
    Returns a validated, canonical snapshot (raises approval_common.Invalid)."""
    s = {"v": 1, "id": secrets.token_hex(16), "argv": list(argv), "cwd": dict(cwd),
         "capability": dict(capability)}
    if reason:
        s["reason"] = str(reason)[:C.MAX_REASON]
    if origin:
        s["origin"] = origin
    return C.validate_snapshot(s)


def request_approval(sock_path, snap, wait):
    """Submit snap and wait (at most `wait` seconds) for the user's decision."""
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(sock_path)
        _pid, uid, ns = C.peer_info(s)
        if uid != os.getuid() or ns != C.own_pidns():
            return {"decision": "refused", "reason": "approval service is not a same-user host process"}
        try:
            C.send_msg(s, {"op": "request", "snapshot": snap})
        except (BrokenPipeError, ConnectionResetError):
            pass               # a busy service answers and hangs up without reading: the answer is there
        r = C.LineReader(s).read_one(wait)
        s.close()
    except (OSError, C.Invalid, C.PeerRefused, UnicodeDecodeError) as e:
        return {"decision": "refused", "reason": f"approval service unavailable ({e.__class__.__name__})"}
    if not isinstance(r, dict) or not isinstance(r.get("decision"), str):
        return {"decision": "refused", "reason": "no answer from the approval service"}
    return r


def approved(reply, snap):
    """True only for an approving decision about exactly this snapshot's content."""
    return reply.get("decision") in APPROVED and reply.get("key") == C.content_key(snap)


GIT_CAPS = ("git-user-state", "git-network", "git-config")


def snapshot_from_git_approval(approval, root, rootfd, reason=None):
    """Turn broker-git.py's needs-approval object (docs/git-broker.md):
        {"version":1,"kind":"git","op":..,"capability":"git-user-state"|"git-network"|"git-config",
         "argv":[...],"cwd":"project-relative","session":..,"branch":..}
    into a snapshot. argv and cwd are agent text: cwd is resolved beneath the project with
    descriptors (no symlinks, no ..) and recorded as (path, dev, inode). Every field ends up
    in the grant key and is shown escaped. Raises approval_common.Invalid."""
    a = approval
    if not isinstance(a, dict) or set(a) != {"version", "kind", "op", "capability", "argv", "cwd", "session", "branch"}:
        raise C.Invalid("git approval object has missing or unknown fields")
    if a["version"] != 1 or a["kind"] != "git":
        raise C.Invalid("unsupported git approval object")
    if a["capability"] not in GIT_CAPS:
        raise C.Invalid("unknown git capability")
    argv = a["argv"]
    if not isinstance(argv, list) or len(argv) > 200:
        raise C.Invalid("bad git argv")
    comps = C.rel_components(root, a["cwd"] if a["cwd"] not in ("", None) else ".")
    fd = C.open_beneath(rootfd, comps)
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    cwd = {"path": root + ("/" + "/".join(comps) if comps else ""), "dev": st.st_dev, "ino": st.st_ino}
    cap = {"kind": "git", "op": a["op"], "capability": a["capability"], "argv": list(argv),
           "branch": a["branch"], "git_session": a["session"]}
    return new_snapshot(["git"] + list(argv), cwd, cap, reason=reason, origin="git-broker")
