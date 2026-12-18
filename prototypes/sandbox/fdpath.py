"""Descriptor-based path resolution shared by host-side obl helpers.

open_rel() is the same algorithm as control-watcher.py's open_rel: a project-relative
path is opened component by component from a root directory fd with
O_DIRECTORY|O_NOFOLLOW, so a symlink (or a non-directory) anywhere on the path makes
resolution fail with ELOOP/ENOTDIR instead of leaving the project. `..` is refused.

Differences from the watcher's copy: the root is reopened with openat(rootfd, ".") rather
than os.dup(rootfd). A dup shares the open file description, and on btrfs a directory
listing through it misses entries created after rootfd was opened (measured). Also no
permission repair. The watcher fixes chmod games
on directories it must move; the git broker only reads, so a directory it can't open is
simply refused.
"""
import errno, os, stat

DIRFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILEFLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY


def components(rel):
    """Split a project-relative bytes path into its components; refuses `..`."""
    out = [c for c in rel.split(b"/") if c and c != b"."]
    if b".." in out:
        raise OSError(errno.EPERM, "dotdot")
    return out


def open_rel(rootfd, rel):
    """Open directory rel (bytes, relative to rootfd) component by component, no symlinks.
    Returns a new fd the caller must close."""
    fd = os.open(".", DIRFLAGS, dir_fd=rootfd)   # fresh description, not a dup (see above)
    try:
        for comp in components(rel):
            nfd = os.open(comp, DIRFLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


def split(rel):
    """b"a/b/c" -> (b"a/b", b"c"); b"c" -> (b"", b"c")."""
    comps = components(rel)
    if not comps:
        return b"", b""
    return b"/".join(comps[:-1]), comps[-1]


def lstat_at(dfd, name):
    """lstat of one entry of an open directory; None if it doesn't exist."""
    try:
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def is_dir(st):
    return st is not None and stat.S_ISDIR(st.st_mode)
