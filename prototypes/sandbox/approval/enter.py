#!/usr/bin/python3 -I -S
"""Run one approved command INSIDE the running session sandbox, with the host's network.

The escalation broker starts this as `/usr/bin/python3 -I -S enter.py`, with one JSON document on
stdin and a status pipe whose fd number is in that document (the only inherited fd besides 0/1/2).
The command joins the session sandbox's namespaces the way `flatpak enter` / util-linux
`nsenter --user --mount --pid --ipc --uts --cgroup` do, so it gets exactly the session's mounts:
the same masked secrets, the same read-only control entries, the same watcher, the same private
/tmp, and the sandbox's own IPC, UTS and cgroup namespaces (no host SysV shared memory, queues or
semaphores). It keeps the host's network namespace (the network approval) and nothing else of the
host.

Guarantees:
  - it enters only the sandbox the request came from: the pid in the session's sandbox info file,
    held through a pidfd, must match the pid and start time recorded when the request arrived,
    must be PID 1 of its own PID namespace with that namespace's id as the info file states, and
    the namespaces opened are compared again after opening (a reused pid is refused);
  - the command is a member of the sandbox's PID namespace, so the kernel kills it when the
    sandbox's PID 1 dies, whatever else is killed or not;
  - the final process has: its own session and no controlling terminal, stdin /dev/null, stdout and
    stderr the broker's pipe, no other open fd, dumpable 0 until exec, no capability (all five
    sets, bounding set included, checked from /proc/self/status), no_new_privs, the same uid it
    started with, a fixed environment, umask as given, and PDEATHSIG KILL on its parent;
  - its working directory is opened after entering, one component at a time without following
    symlinks, and its (dev, inode) must equal the approved snapshot's, else it is not run;
  - ptrace_scope 0 is refused: the agent could then attach to the command.

Process tree (host PID namespace unless noted):
  helper -> stage 1: joins the owner user namespace, then the mount, IPC, UTS, cgroup and PID
            namespaces, forks
         -> stage 2 (inside the sandbox PID namespace): joins the sandbox's own user namespace,
            drops everything, execs the command.
The helper stays as the supervisor. On SIGTERM (the broker's timeout), when its parent dies, or
when the command ends, it kills the command's session and then every process of the sandbox PID
namespace that still has the HOST network namespace. The sandbox's own processes have the sandbox's
private one, so that selects exactly what entered through here.

What a command that daemonises (double fork, setsid) can still do: nothing past that sweep except
when this helper is itself SIGKILLed. Then the command's own session is killed through the
PDEATHSIG chain, but a process it already moved out of its session lives on, with the host's
network, until the sandbox's PID 1 dies; that is the end of the session at the latest.

Exit status: the command's (128+signal when killed), or 126 when refused or 127 when it cannot be
started. A one-line JSON verdict goes to the status pipe.
"""
import ctypes, fcntl, json, mmap, os, platform, select, signal, stat, struct, sys, time

NS_GET_USERNS = 0xB701
PR_SET_PDEATHSIG, PR_SET_DUMPABLE, PR_CAPBSET_DROP = 1, 4, 24
PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 38, 47, 4
SYS_CAPSET = {"x86_64": 126, "aarch64": 91}.get(platform.machine())
MAX_SPEC = 8 << 20
DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
YAMA = "/proc/sys/kernel/yama/ptrace_scope"
JOINED = ("ipc", "uts", "cgroup")                    # joined besides user, mount and PID; only net stays the host's

libc = ctypes.CDLL(None, use_errno=True)


class Refused(Exception):
    pass


def say(msg):
    try:
        os.write(2, ("obl: " + msg + "\n").encode("utf-8", "replace"))
    except OSError:
        pass


def prctl(opt, a=0, b=0, c=0, d=0):
    if libc.prctl(opt, ctypes.c_ulong(a), ctypes.c_ulong(b), ctypes.c_ulong(c), ctypes.c_ulong(d)) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def ns_id(path):
    st = os.stat(path)
    return [st.st_dev, st.st_ino]


def proc_start(pid):
    """Start time of a process in clock ticks since boot (field 22 of /proc/PID/stat)."""
    with open(f"/proc/{pid}/stat", "rb") as f:
        return int(f.read().rsplit(b")", 1)[1].split()[19])


def innermost_pid(pid):
    """(depth, pid inside its own namespace) from the NSpid line."""
    with open(f"/proc/{pid}/status", "rb") as f:
        for line in f.read().split(b"\n"):
            if line.startswith(b"NSpid:"):
                v = line.split()[1:]
                return len(v), int(v[-1])
    raise Refused("cannot read the sandbox's process status")


# ---------------------------------------------------------------- the sandbox to enter
class Target:
    """The session sandbox, identified and held. close() releases every descriptor."""

    def __init__(self, spec):
        try:
            with open(spec["info"], "rb") as f:
                info = json.loads(f.read(65536))
            pid = int(info["child-pid"])
        except (OSError, ValueError, KeyError, TypeError):
            raise Refused("the session's sandbox info is unreadable")
        if pid != spec["pid"]:
            raise Refused("the session sandbox is not the one that asked")
        try:
            self.pidfd = os.pidfd_open(pid)
        except OSError:
            raise Refused("the session sandbox has ended")
        self.pid, self.fds = pid, {}
        try:
            self._identify(spec, info)
        except BaseException:
            self.close()
            raise

    def _same(self, spec):
        if proc_start(self.pid) != spec["start"]:
            raise Refused("the session sandbox is not the one that asked (process id reused)")
        try:
            signal.pidfd_send_signal(self.pidfd, 0)
        except ProcessLookupError:
            raise Refused("the session sandbox has ended")
        except PermissionError:
            pass

    def _identify(self, spec, info):
        pid = self.pid
        try:
            self._same(spec)
            depth, inner = innermost_pid(pid)
            if depth < 2 or inner != 1:
                raise Refused("that process is not the init of a sandbox PID namespace")
            if os.stat(f"/proc/{pid}").st_uid != os.getuid():
                raise Refused("the session sandbox belongs to another user")
            ids = {n: ns_id(f"/proc/{pid}/ns/{n}") for n in ("pid", "mnt", "user", "net") + JOINED}
        except OSError:
            raise Refused("the session sandbox has ended")
        for n, key in (("pid", "pid-namespace"), ("mnt", "mnt-namespace"), ("net", "net-namespace")):
            if info.get(key) is not None and info[key] != ids[n][1]:
                raise Refused(f"the sandbox's {n} namespace is not the one it started with")
        if ids["pid"] != spec["pidns"]:
            raise Refused("the session sandbox is not the one that asked (PID namespace differs)")
        self.host_net = ns_id("/proc/self/ns/net")
        for n in ("pid", "mnt", "user", "net"):
            if ids[n] == ns_id(f"/proc/self/ns/{n}"):
                raise Refused(f"the process is in this helper's own {n} namespace, not in a sandbox")
        try:
            for n in ("mnt", "pid", "user") + JOINED:
                self.fds[n] = os.open(f"/proc/{pid}/ns/{n}", os.O_RDONLY | os.O_CLOEXEC)
            owner = fcntl.ioctl(self.fds["mnt"], NS_GET_USERNS)
            os.set_inheritable(owner, False)
            self.fds["owner"] = owner
        except OSError:
            raise Refused("cannot open the sandbox's namespaces")
        # After opening: the same live process, and the descriptors are the namespaces it is in now.
        self._same(spec)
        for n in ("mnt", "pid", "user") + JOINED:
            st = os.fstat(self.fds[n])
            if [st.st_dev, st.st_ino] != ids[n] or ns_id(f"/proc/{pid}/ns/{n}") != ids[n]:
                raise Refused("the session sandbox changed while it was being entered")
        self.ids = ids
        self.same_user = os.fstat(self.fds["owner"]).st_ino == ids["user"][1]

    def close(self):
        for fd in list(self.fds.values()) + [self.pidfd]:
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = {}


# ---------------------------------------------------------------- stage 2: inside the sandbox
def open_nofollow(path):
    """Directory by absolute path, every component O_NOFOLLOW, no '..'."""
    fd = os.open("/", DIRFLAGS)
    try:
        for c in path.split("/"):
            if c in ("", "."):
                continue
            if c == "..":
                raise OSError(0, "'..'")
            nfd = os.open(c, DIRFLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def drop_everything():
    for cap in range(64):
        try:
            prctl(PR_CAPBSET_DROP, cap)
        except OSError:
            pass                                    # EINVAL past the last capability
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL)
    if SYS_CAPSET is None:
        raise Refused("unsupported CPU architecture for dropping capabilities")
    hdr = ctypes.create_string_buffer(struct.pack("Ii", 0x20080522, 0))      # _LINUX_CAPABILITY_VERSION_3, this process
    data = ctypes.create_string_buffer(24)                                    # two sets of (effective, permitted, inheritable)
    if libc.syscall(SYS_CAPSET, hdr, data) != 0:
        e = ctypes.get_errno()
        raise Refused(f"cannot drop capabilities: {os.strerror(e)}")
    prctl(PR_SET_NO_NEW_PRIVS, 1)


def check_status(uid):
    """No capability in any set, no_new_privs on, uid unchanged: read back, not assumed."""
    vals = {}
    with open("/proc/self/status", "rb") as f:
        for line in f.read().split(b"\n"):
            k, _, v = line.partition(b":")
            vals[k.decode()] = v.split()
    for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if not vals.get(k) or int(vals[k][0], 16) != 0:
            raise Refused(f"{k} is not empty after dropping capabilities")
    if vals.get("NoNewPrivs") != [b"1"]:
        raise Refused("no_new_privs is not set")
    now = tuple(int(x) for x in vals["Uid"][:4])
    if now != (uid, uid, uid, uid):
        raise Refused("the user id inside the sandbox differs from the one outside")


def refuse_in_child(shared, why):
    shared[0:1] = b"\x01"
    msg = why.encode("utf-8", "replace")[:900]
    shared[16:16 + len(msg)] = msg
    say(f"refused: {why}; not run")
    os._exit(126)


def stage2(spec, target, shared, live_r):
    """Inside the sandbox's PID namespace. Never returns."""
    try:
        os.setsid()
        prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        prctl(PR_SET_DUMPABLE, 0)
        if select.select([live_r], [], [], 0)[0]:            # stage 1 died before PDEATHSIG took hold
            os._exit(125)
        uid = spec["uid"]
        if not target.same_user:
            os.setns(target.fds["user"], os.CLONE_NEWUSER)
        if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, spec["gid"], spec["gid"]):
            raise Refused("the user id inside the sandbox differs from the one outside")
        for fd in (1, 2):
            if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                raise Refused("standard output is not a pipe")
        nul = os.open("/dev/null", os.O_RDWR | os.O_CLOEXEC)
        os.dup2(nul, 0, inheritable=True)
        os.closerange(3, 1 << 20)                              # every other descriptor, the namespace ones included
        cwd = spec["cwd"]
        try:
            fd = open_nofollow(cwd["path"])
            st = os.fstat(fd)
        except OSError as e:
            raise Refused(f"the approved working directory is gone ({e.strerror or 'a path component is not a plain directory'})")
        if [st.st_dev, st.st_ino] != [cwd["dev"], cwd["ino"]]:
            os.close(fd)
            raise Refused("working directory changed since approval")
        os.fchdir(fd)
        os.close(fd)
        os.umask(spec["umask"])
        drop_everything()
        check_status(uid)
        signal.pthread_sigmask(signal.SIG_SETMASK, [])
        for s in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(s, signal.SIG_DFL)
        argv, env = spec["argv"], spec["env"]
        shared[0:1] = b"\x02"
        try:
            os.execvpe(argv[0], argv, env)
        except OSError as e:
            shared[0:1] = b"\x03"
            say(f"cannot run the approved command: {e.strerror}")
            os._exit(127)
    except Refused as e:
        refuse_in_child(shared, str(e))
    except BaseException as e:
        refuse_in_child(shared, f"cannot enter the sandbox ({e.__class__.__name__}: {e})")
    os._exit(126)


def stage1(spec, target, shared, hpid, live_r, live_w):
    """Joins the sandbox's mount, IPC, UTS, cgroup and PID namespaces (host PID namespace). Never returns."""
    try:
        prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        if os.getppid() != hpid:
            os._exit(125)
        prctl(PR_SET_DUMPABLE, 0)
        os.setns(target.fds["owner"], os.CLONE_NEWUSER)       # the user namespace that owns the mount namespace
        os.setns(target.fds["mnt"], os.CLONE_NEWNS)
        os.setns(target.fds["ipc"], os.CLONE_NEWIPC)
        os.setns(target.fds["uts"], os.CLONE_NEWUTS)
        os.setns(target.fds["cgroup"], os.CLONE_NEWCGROUP)
        os.setns(target.fds["pid"], os.CLONE_NEWPID)          # applies to children
        try:
            pid = os.fork()
        except OSError as e:
            raise Refused("the session sandbox has ended" if e.errno == 12 else f"fork failed: {e.strerror}")
        if pid == 0:
            os.close(live_w)
            stage2(spec, target, shared, live_r)
        os.close(live_r)
        shared[8:16] = struct.pack("q", pid)                  # host-side number of the command's process
        _, st = os.waitpid(pid, 0)
        os._exit(os.waitstatus_to_exitcode(st) & 0xFF if os.WIFEXITED(st) else 128 + os.WTERMSIG(st))
    except Refused as e:
        refuse_in_child(shared, str(e))
    except BaseException as e:
        refuse_in_child(shared, f"cannot enter the sandbox ({e.__class__.__name__}: {e})")
    os._exit(126)


# ---------------------------------------------------------------- the supervisor
def sweep(target):
    """Kill every process of the sandbox PID namespace that has the host's network namespace.
    Each candidate is held through a pidfd before its namespaces are read, so a recycled number
    is never signalled. Repeats until a pass finds nothing; bounded."""
    sb_pidns = target.ids["pid"]
    for _ in range(100):
        hit = 0
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                pfd = os.pidfd_open(int(name))
            except OSError:
                continue
            try:
                try:
                    pidns, net = ns_id(f"/proc/{name}/ns/pid"), ns_id(f"/proc/{name}/ns/net")
                except OSError:
                    continue
                if pidns != sb_pidns or net != target.host_net or select.select([pfd], [], [], 0)[0]:
                    continue
                try:
                    signal.pidfd_send_signal(pfd, signal.SIGKILL)
                    hit += 1
                except OSError:
                    pass
            finally:
                os.close(pfd)
        if not hit:
            return
        time.sleep(0.02)


def kill_session(shared):
    """The command's own session (host-side number from stage 1)."""
    pid = struct.unpack("q", shared[8:16])[0]
    if pid > 1:
        try:
            os.killpg(pid, signal.SIGKILL)
        except OSError:
            pass


def main():
    sfd = None
    try:
        spec = json.loads(sys.stdin.buffer.read(MAX_SPEC))
        sfd = int(spec["status_fd"])
    except (ValueError, KeyError, TypeError):
        say("refused: unreadable request")
        return 126
    os.closerange(3, sfd)
    os.closerange(sfd + 1, 1 << 20)

    def done(verdict, rc, note=""):
        try:
            os.write(sfd, (json.dumps({"verdict": verdict, "rc": rc, "note": note}) + "\n").encode())
        except OSError:
            pass
        return rc

    try:
        prctl(PR_SET_PDEATHSIG, signal.SIGTERM)
        if os.getppid() != spec["parent"]:
            raise Refused("the broker is gone")
        try:
            scope = int(open(YAMA).read().strip())
        except (OSError, ValueError):
            scope = 0
        if scope < 1:
            raise Refused("kernel.yama.ptrace_scope is 0 (or unreadable): a process in the sandbox could attach to the "
                          "approved command. Set it to 1 or higher to use approvals")
        a = spec["argv"]
        if not (isinstance(a, list) and a and all(isinstance(x, str) and "\0" not in x for x in a)) or not a[0]:
            raise Refused("bad command")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in spec["env"].items()):
            raise Refused("bad environment")
        spec["uid"], spec["gid"] = os.getuid(), os.getgid()
        target = Target(spec)
    except Refused as e:
        say(f"refused: {e}; not run")
        return done("refused", 126, str(e))
    except (KeyError, TypeError, ValueError):
        say("refused: unreadable request")
        return done("refused", 126, "unreadable request")

    wake_r, wake_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, lambda *_: None)
    shared = mmap.mmap(-1, 1024)
    live_r, live_w = os.pipe2(os.O_CLOEXEC)
    hpid = os.getpid()
    f1 = os.fork()
    if f1 == 0:
        os.close(wake_r), os.close(wake_w), os.close(sfd)
        stage1(spec, target, shared, hpid, live_r, live_w)
    os.close(live_r), os.close(live_w)
    f1fd = os.pidfd_open(f1)
    stopped = False
    while True:
        r, _, _ = select.select([f1fd, wake_r], [], [], 1.0)
        if wake_r in r:
            stopped = True
            break
        if f1fd in r:
            break
    kill_session(shared)
    if stopped:
        try:
            os.kill(f1, signal.SIGKILL)
        except OSError:
            pass
    _, st = os.waitpid(f1, 0)
    sweep(target)
    target.close()
    state = shared[0]
    if state == 1:
        return done("refused", 126, bytes(shared[16:916]).split(b"\0")[0].decode("utf-8", "replace"))
    rc = os.waitstatus_to_exitcode(st)
    rc = rc if rc >= 0 else 128 - rc
    return done("ran" if state in (2, 3) else "error", rc, "terminated" if stopped else "")


if __name__ == "__main__":
    sys.exit(main())
