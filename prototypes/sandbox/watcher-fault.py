#!/usr/bin/env python3
"""Test helper: stands in for control-watcher.py (copied next to a copy of obl-sandbox-run) and
runs the real one with one fault injected: renameat2() fails with EPERM for the entry named by
$OBL_FAULT_UNMOVABLE ("DIR/NAME", relative to nothing: the last two path components), whether it
is moved to the quarantine dir or renamed in place. That is what a genuinely unmovable entry
looks like to the watcher, without any switch in the shipped code."""
import ctypes, errno, os, runpy, sys

REAL = os.environ["OBL_FAULT_REAL_WATCHER"]
WANT = os.environ.get("OBL_FAULT_UNMOVABLE", "")
make = ctypes.CDLL


class Libc:
    def __init__(self, lib):
        self.lib = lib

    def __getattr__(self, name):
        fn = getattr(self.lib, name)
        if name != "renameat2":
            return fn

        class Fault:
            argtypes = None

            def __call__(self, sfd, name_, dfd, dest, flags):
                try:
                    where = os.readlink("/proc/self/fd/%d" % sfd)
                except OSError:
                    where = ""
                if WANT and (os.path.basename(where) + "/" + os.fsdecode(name_)) == WANT:
                    ctypes.set_errno(errno.EPERM)
                    return -1
                return fn(sfd, name_, dfd, dest, flags)
        return Fault()


ctypes.CDLL = lambda *a, **k: Libc(make(*a, **k))
sys.argv[0] = REAL
runpy.run_path(REAL, run_name="__main__")
