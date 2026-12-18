"""Paths, brand, project detection, small file helpers. No third-party imports, no use of the current
directory except to find the project the user is standing in."""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent          # checkout, or ~/.local/share/obl/versions/<v>
SANDBOX_DIR = APP_ROOT / "prototypes" / "sandbox"


class UserError(Exception):
    """A problem the user can act on; printed without a traceback."""

    def __init__(self, msg, code=2):
        super().__init__(msg)
        self.code = code


# ---------------------------------------------------------------- brand
def _brand() -> dict:
    b = {"name": "obl", "command": "obl", "tagline": ""}
    try:
        b.update({k: v for k, v in json.loads((APP_ROOT / "config" / "brand.json").read_text()).items()
                  if isinstance(v, str) and v})
    except (OSError, ValueError, AttributeError):
        pass
    return b


BRAND = _brand()
NAME, CMD = BRAND["name"], BRAND["command"]


def say(msg: str):
    try:
        sys.stderr.write(f"{NAME}: {msg}\n")
        sys.stderr.flush()
    except OSError:                                      # the terminal is gone; cleanup must go on
        pass


def visible(s: str) -> str:
    """Text safe to print: control characters and undecodable bytes are shown escaped."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode() for c in s)


# ---------------------------------------------------------------- paths
@dataclass(frozen=True)
class Paths:
    home: Path
    run: Path          # per-session runtime dirs live under here
    test: bool = False

    @property
    def config(self): return self.home / ".config" / "obl"
    @property
    def share(self): return self.home / ".local" / "share" / "obl"
    @property
    def state(self): return self.home / ".local" / "state" / "obl"
    @property
    def keys(self): return self.config / "keys"
    @property
    def settings(self): return self.config / "config.toml"
    @property
    def projects(self): return self.share / "projects"
    @property
    def global_memory(self): return self.share / "memory"
    @property
    def ledger(self): return self.state / "ledger"
    @property
    def logs(self): return self.state / "logs"

    def quarantine(self, pid: str): return self.state / "quarantine" / pid


def make_paths(test_home: str | None = None) -> Paths:
    """The real user's home comes from the password database, not $HOME. `test_home` is only ever set by the
    hidden --test-home argument (tests and the installer), which nothing inside the sandbox can reach."""
    if test_home:
        h = Path(test_home).resolve()
        return Paths(h, h / "r", True)        # short: unix socket paths end at 107 bytes
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    rt = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    try:
        st = os.stat(rt)
        if st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) & 0o077:
            raise UserError(f"{rt} must belong to you and have mode 0700")
    except OSError:
        raise UserError("no usable runtime directory: XDG_RUNTIME_DIR is unset or missing (log in through a normal session)")
    return Paths(home, Path(rt).resolve() / "obl")


def private_dir(p: Path) -> Path:
    """Create p (and parents) and make sure it is ours, a real directory, and 0700."""
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise UserError(f"{p} is not a directory owned by you")
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(p, 0o700)
    return p


def atomic_write(p: Path, data: str | bytes, mode=0o600):
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".tmp-")      # mkstemp creates it 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- project
@dataclass(frozen=True)
class Project:
    root: Path
    id: str
    git: bool

    def dir(self, paths: Paths) -> Path: return paths.projects / self.id


def project_id(root: Path) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", root.name).strip("-.")[:40] or "project"
    return f"{slug}-{hashlib.sha256(os.fsencode(str(root))).hexdigest()[:12]}"


def inside(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


SYSTEM_DIRS = ("/usr", "/etc", "/opt", "/boot", "/proc", "/sys", "/dev", "/bin", "/sbin", "/lib", "/lib64", "/var/lib")


def find_project(start: str | os.PathLike | None = None) -> Project:
    """Git root if there is one at or above `start`, else the folder itself."""
    try:
        here = Path(os.path.realpath(start if start is not None else os.getcwd(), strict=True))
    except OSError as e:
        raise UserError(f"can't use this folder: {e.strerror}")
    if not here.is_dir():
        raise UserError(f"{visible(str(here))} is not a folder")
    for d in (here, *here.parents):
        if os.path.lexists(d / ".git"):
            return Project(d, project_id(d), True)
    return Project(here, project_id(here), False)


def check_project(project: Project, paths: Paths):
    """Refuse folders that would expose far more than one project, or the launcher's own files."""
    r = project.root
    why = None
    if r == Path("/") or inside(paths.home, r):
        why = "it contains your whole home directory"
    elif any(inside(r, Path(d)) for d in SYSTEM_DIRS) or (not paths.test and inside(r, Path("/run"))):
        why = "it is a system directory"
    elif any(inside(r, d) or inside(d, r) for d in (paths.config, paths.share, paths.state, paths.run)):
        why = f"it overlaps {NAME}'s own data (keys, sessions, ledger)"
    elif inside(APP_ROOT, r):
        why = (f"the {NAME} you are running lives inside it, so the agent could rewrite its own launcher. Install it "
               f"first (scripts/install.sh) and run the installed command")
    elif not os.access(r, os.W_OK | os.X_OK):
        why = "you can't write to it"
    if why:
        raise UserError(f"won't start in {visible(str(r))}: {why}. cd into a project folder first.")


def worktree_common_dir(project: Project) -> Path | None:
    """For a linked git worktree: the main repository's .git, so local git reads work inside. Only when the link is
    genuine (git's own back-link names this worktree), so a planted .git file can't get another path mounted."""
    link = project.root / ".git"
    try:
        if not stat.S_ISREG(os.lstat(link).st_mode):
            return None
        head = link.read_text()[:4096]
        if not head.startswith("gitdir: "):
            return None
        gd = Path(os.path.realpath(project.root / head[8:].strip(), strict=True))
        if Path(os.path.realpath((gd / "gitdir").read_text().strip())) != link:
            return None
        common = Path(os.path.realpath(gd / (gd / "commondir").read_text().strip(), strict=True))
        if gd.parent == common / "worktrees" and (common / "objects").is_dir() and (common / "HEAD").is_file():
            return common
    except (OSError, ValueError):
        pass
    return None
