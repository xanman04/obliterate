"""Provider API keys: one per project, plus a default. Files are 0600 in a 0700 dir that is never mounted.
A key never goes into argv, a child's environment, a log or an error message."""
from __future__ import annotations

import getpass
import json
import os
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .common import CMD, Paths, Project, UserError, atomic_write, private_dir
from .settings import Settings


@dataclass
class Key:
    value: str = field(repr=False)
    source: str            # "project" | "default" | "env"
    detail: str = ""

    def label(self) -> str:
        tail = f"ending in {self.value[-4:]}" if len(self.value) >= 12 else "set"
        what = {"project": "this project's key", "default": "the default key", "env": f"the key in ${self.detail}"}[self.source]
        return f"{what}, {tail}"


def key_file(paths: Paths, project: Project | None) -> Path:
    return paths.keys / (project.id if project else "default")


def clean(raw: str) -> str:
    k = raw.strip()
    if not k:
        raise UserError("no key given; nothing was changed")
    if len(k) > 4096 or not k.isascii() or any(c.isspace() or not c.isprintable() for c in k):
        raise UserError("that doesn't look like an API key (spaces or unusual characters); nothing was changed")
    return k


def _read(p: Path, provider_id: str) -> str | None:
    """File format: JSON {"provider": id, "key": ...}; a bare key (written by hand) is accepted too."""
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise UserError(f"can't read the key file {p}: {e.strerror}")
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise UserError(f"the key file {p} isn't a regular file owned by you")
        if st.st_mode & 0o077:
            raise UserError(f"the key file {p} is readable by others; run: chmod 600 '{p}'")
        text = f.read(16384).strip()
    if not text.startswith("{"):
        return clean(text) if text else None
    try:
        doc = json.loads(text)
        saved, value = doc["provider"], clean(doc["key"])
    except (ValueError, KeyError, TypeError, AttributeError):
        raise UserError(f"the key file {p} is damaged; run `{CMD} key set` again")
    if saved != provider_id:
        raise UserError(f"the saved key {p.name!r} belongs to provider {saved!r}, but the settings select {provider_id!r}. "
                        f"It was not sent. Run `{CMD} key set` with the new provider's key.")
    return value


def resolve(paths: Paths, project: Project | None, s: Settings) -> Key | None:
    """Project key, then default key, then the profile's variable from the launcher's own environment."""
    if project:
        v = _read(key_file(paths, project), s.provider_id)
        if v:
            return Key(v, "project")
    v = _read(key_file(paths, None), s.provider_id)
    if v:
        return Key(v, "default")
    for name in s.key_env:
        if os.environ.get(name):
            return Key(clean(os.environ[name]), "env", name)
    return None


def missing_message(s: Settings) -> str:
    return (f"no API key yet. Set one for this project with `{CMD} key set`, or one for all projects with "
            f"`{CMD} key set --default`. (${s.key_env[0]} in your environment works too.)")


def command(args: list[str], paths: Paths, project: Project | None, s: Settings) -> int:
    usage = f"usage: {CMD} key set|show|remove [--default] [--stdin]"
    flags, rest = {a for a in args if a.startswith("-")}, [a for a in args if not a.startswith("-")]
    if len(rest) != 1 or rest[0] not in ("set", "show", "remove") or not flags <= {"--default", "--stdin"} \
            or ("--stdin" in flags and rest[0] != "set"):
        # rest may hold a key someone typed as an argument: never echo it
        raise UserError(usage + ("\nThe key is asked for, never passed as an argument (it would end up in your shell history)."
                                 if rest[:1] == ["set"] and len(rest) > 1 else ""))
    target = None if "--default" in flags else project
    p = key_file(paths, target)
    what = f"project {target.id}" if target else "all projects without their own key (default)"
    if rest[0] == "set":
        if "--stdin" in flags:
            raw = sys.stdin.readline(8192)
        else:
            if not sys.stdin.isatty():
                raise UserError("no terminal to ask on; use --stdin to pipe the key in")
            raw = getpass.getpass(f"API key for {what} (not shown): ")
        k = clean(raw)
        private_dir(paths.config)
        private_dir(paths.keys)
        atomic_write(p, json.dumps({"provider": s.provider_id, "key": k}) + "\n")
        print(f"saved for {what}")
        return 0
    if rest[0] == "remove":
        try:
            os.unlink(p)
            print(f"removed the key for {what}")
            return 0
        except FileNotFoundError:
            print(f"no key was set for {what}")
            return 1
    k = resolve(paths, target, s)
    print(f"{CMD} uses {k.label()}" if k else missing_message(s))
    return 0 if k else 1
