"""First process inside the sandbox (run as `python3 -I inner.py launch.json`), before anything the agent controls.

1. Moves the engine into its own session. Without this the sandbox shares a process group with the host-side
   runner and watcher, and kill(0, SIGKILL) reaches across the PID namespace and kills them.
2. With a terminal: makes the launcher's pty the controlling terminal and runs the engine as its foreground job, so
   Ctrl+C, Ctrl+Z, resize and shells' job control work as usual.
3. Takes three one-byte orders from the launcher on a socketpair: I (interrupt), T (shut down), C (continue after a
   stop), and reports back: S (engine started), Z (the engine stopped itself
   with Ctrl+Z). Launcher gone = shut down.
"""
import fcntl
import json
import os
import select
import signal
import sys
import termios
import time

GRACE = 3.0


def main():
    with open(sys.argv[1]) as f:
        spec = json.load(f)
    ctl, tty = spec["ctl"], spec["tty"]
    try:
        os.setsid()
    except PermissionError:                       # already a group leader: one fork gets us out
        pid = os.fork()
        if pid:
            os._exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 0xFF)
        os.setsid()
    if tty:
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    env = {**os.environ, **spec["env"]}
    rd, wr = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    os.set_inheritable(ctl, False)
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    gate_r, gate_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        os.close(gate_w)
        os.read(gate_r, 1)                        # wait until we are the foreground group
        for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP, signal.SIGTSTP, signal.SIGTTIN,
                  signal.SIGTTOU, signal.SIGPIPE, signal.SIGCHLD):
            signal.signal(s, signal.SIG_DFL)
        try:
            os.execve(spec["argv"][0], spec["argv"], env)
        except OSError as e:
            os.write(2, f"can't start the engine: {e.strerror}\n".encode())
            os._exit(127)
    os.setpgid(pid, pid)
    if tty:
        os.tcsetpgrp(0, pid)
    os.write(ctl, b"S")
    os.close(gate_r)
    os.close(gate_w)

    signal.set_wakeup_fd(wr, warn_on_full_buffer=False)
    for s in (signal.SIGCHLD, signal.SIGHUP, signal.SIGTERM):
        signal.signal(s, lambda *_: None)
    for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP, signal.SIGTTIN):
        signal.signal(s, signal.SIG_IGN)

    def kill(sig):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            pass

    deadline, open_ctl = None, True
    while True:
        try:
            p, st = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
        except ChildProcessError:
            return 1
        if p:
            if not os.WIFSTOPPED(st):
                rc = os.waitstatus_to_exitcode(st)
                return rc if rc >= 0 else 128 - rc
            if deadline is None and open_ctl:
                if tty:
                    os.tcsetpgrp(0, os.getpgrp())
                os.write(ctl, b"Z")
        stop = False
        if deadline is not None and time.monotonic() > deadline:
            kill(signal.SIGKILL)
        wait = None if deadline is None else max(0.05, min(0.5, deadline - time.monotonic()))
        r, _, _ = select.select([rd] + ([ctl] if open_ctl else []), [], [], wait)
        if rd in r:
            stop = any(b in (signal.SIGHUP, signal.SIGTERM) for b in os.read(rd, 256))
        if ctl in r:
            try:
                orders = os.read(ctl, 64)
            except OSError:
                orders = b""
            if not orders:
                open_ctl, stop = False, True
            if b"I" in orders:
                kill(signal.SIGINT)
            if b"C" in orders:
                if tty:
                    os.tcsetpgrp(0, pid)
                kill(signal.SIGCONT)
            stop = stop or b"T" in orders
        if stop and deadline is None:
            deadline = time.monotonic() + GRACE
            kill(signal.SIGTERM)
            kill(signal.SIGCONT)


sys.exit(main())
