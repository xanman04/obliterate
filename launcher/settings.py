"""User settings (~/.config/obl/config.toml) and provider profiles."""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .common import APP_ROOT, NAME, Paths, UserError, atomic_write, private_dir

EXAMPLE = """\
# {name} settings. Every line is optional; the values shown are the defaults.
# A mistake here stops {name} at launch with the key or line that is wrong.

# Provider profile: a file name (without .toml) from {name}'s own providers/ folder, or from
# ~/.config/obl/providers/ (yours win). Copy a shipped profile there to add a provider.
#provider = "abliteration"

# Theme name (a JSON file in {name}'s themes).
#theme = "obl"

# Token savers: true or false for all of them, or one by one in a section (shown further down).
#savers = true

# Spend limits in USD. The provider-side limit of your key is the hard backstop.
#[limits]
#session = 0.50
#day = 1.00

# Savers one by one (use this instead of the savers line above).
#[savers]
#cache_header = true   # cache hint header, when the provider profile names one
#ansi = true           # drop colour codes from command output
#progress = true       # keep only the last state of progress bars
#repeats = true        # collapse identical lines
#head_tail = true      # long output: first and last part, the full text stays on disk
#compact_base = false  # slightly shorter base prompt

# Optional: tell yourself when the agent is waiting for an approval. A program to run, written as a
# list: the first item is its absolute path, the rest are fixed arguments (no shell, no placeholders).
# {name} sets OBL_NOTIFY_EVENT ("waiting" or "resolved"), OBL_NOTIFY_TITLE and OBL_NOTIFY_DETAILS in its
# environment; the text names only the kind of permission, the program's name and its argument count.
# It runs at most once per 30 seconds and is only a notice: you answer in the `obl approve` pane.
# `notify_resolved` is the optional second program, run once nothing is waiting any more.
#[approvals]
#notify = ["/usr/bin/notify-send", "obl: approval waiting"]
#notify_resolved = ["/usr/bin/true"]

# Model and reasoning effort per role: main, scout, worker, verify, escalate, utility.
#[roles.main]
#model = "abliterated-model-large-v2"
#effort = "low"
"""

TOP = {"provider", "theme", "savers", "limits", "roles", "approvals"}
SAVERS = {"cache_header": True, "ansi": True, "progress": True, "repeats": True, "head_tail": True, "compact_base": False}


@dataclass
class Settings:
    profile: dict
    profile_name: str
    profile_path: Path
    theme: str = "obl"
    savers: dict = field(default_factory=lambda: dict(SAVERS))
    limits: dict = field(default_factory=dict)
    notify: list | None = None
    notify_resolved: list | None = None

    @property
    def provider_id(self): return self.profile["provider"]["id"]
    @property
    def key_env(self): return list(self.profile["provider"]["env"])


def _load_toml(p: Path) -> tuple[dict, str]:
    try:
        text = p.read_text()
        return tomllib.loads(text), text
    except tomllib.TOMLDecodeError as e:
        raise UserError(f"{p}: {e}")                     # the message carries line and column
    except (OSError, UnicodeDecodeError) as e:
        raise UserError(f"can't read {p}: {getattr(e, 'strerror', None) or 'not UTF-8 text'}")


def _bad(p: Path, text: str, key: str, why: str):
    """Error that names the key, and its line when it can be found."""
    leaf = key.split(".")[-1]
    pat = re.compile(rf"^\s*(?:\[\s*{re.escape(key)}\s*\]|\"?{re.escape(leaf)}\"?\s*=)")
    line = next((i for i, ln in enumerate(text.splitlines(), 1) if pat.match(ln)), None)
    raise UserError(f"{p}{f', line {line}' if line else ''}: {key}: {why}")


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and 0 < v < 1e6


def check_profile(doc: dict, p: Path, text: str):
    def need(cond, key, why):
        if not cond:
            _bad(p, text, key, why)
    prov = doc.get("provider")
    need(isinstance(prov, dict), "provider", "this section is required")
    for k in ("id", "name", "package", "base_url"):
        need(isinstance(prov.get(k), str) and prov[k], f"provider.{k}", "must be a non-empty string")
    need(re.fullmatch(r"[A-Za-z0-9._-]+", prov["id"]), "provider.id", "use letters, digits, . _ -")
    env = prov.get("env")
    need(isinstance(env, list) and env and all(isinstance(e, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", e) for e in env),
         "provider.env", "must be a list with at least one environment variable name")
    u = urlsplit(prov["base_url"])
    need(u.scheme in ("http", "https") and u.hostname, "provider.base_url", "must be an http(s) URL")
    need(u.scheme == "https" or u.hostname in ("127.0.0.1", "localhost", "::1"), "provider.base_url",
         "plain http is only allowed for a server on this computer (your key would be sent unencrypted)")
    hint = prov.get("cache_header", "x")
    need(isinstance(hint, str) and re.fullmatch(r"[A-Za-z0-9-]+", hint) and hint.lower() not in ("authorization", "host", "cookie"),
         "provider.cache_header", "must be an HTTP header name")
    models = doc.get("models")
    need(isinstance(models, dict) and models, "models", "at least one model is required")
    for mid, m in models.items():
        need(isinstance(m, dict), f"models.{mid}", "must be a section")
        for k in ("context", "output"):
            need(isinstance(m.get(k), int) and m[k] > 0, f"models.{mid}.{k}", "must be a positive whole number")
        c = m.get("cost")
        need(isinstance(c, dict), f"models.{mid}.cost", "this section is required (USD per 1M tokens)")
        for k in ("input", "output", "cache_read", "cache_write"):
            v = c.get(k)
            need(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0, f"models.{mid}.cost.{k}", "must be a number >= 0")
    need(isinstance(doc.get("roles"), dict), "roles", "this section is required")


def load(paths: Paths, role_names: list[str]) -> Settings:
    p = paths.settings
    doc, text = ({}, "")
    if p.exists():
        doc, text = _load_toml(p)
    for k in doc:
        if k not in TOP:
            _bad(p, text, k, f"unknown setting (known: {', '.join(sorted(TOP))})")
    name = doc.get("provider", "abliteration")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        _bad(p, text, "provider", "must be a profile name such as \"abliteration\"")
    candidates = [paths.config / "providers" / f"{name}.toml", APP_ROOT / "providers" / f"{name}.toml"]
    pp = next((c for c in candidates if c.is_file()), None)
    if pp is None:
        _bad(p, text, "provider", f"no profile called {name!r} (looked in {candidates[0].parent} and {candidates[1].parent})")
    profile, ptext = _load_toml(pp)
    check_profile(profile, pp, ptext)

    theme = doc.get("theme", "obl")
    if not isinstance(theme, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]*", theme):
        _bad(p, text, "theme", "must be a theme name")
    us = doc.get("savers", True)
    if isinstance(us, bool):
        savers = dict(SAVERS) if us else {k: False for k in SAVERS}
    elif isinstance(us, dict):
        for k, v in us.items():
            if k not in SAVERS:
                _bad(p, text, f"savers.{k}", f"unknown saver (known: {', '.join(SAVERS)})")
            if not isinstance(v, bool):
                _bad(p, text, f"savers.{k}", "must be true or false")
        savers = {**SAVERS, **us}
    else:
        _bad(p, text, "savers", "must be true, false or a [savers] section")

    limits = {k: float(v) for k, v in (profile.get("limits") or {}).items() if k in ("session", "day") and _num(v)}
    limits = {"session": 0.5, "day": 1.0, **limits}
    ul = doc.get("limits", {})
    if not isinstance(ul, dict):
        _bad(p, text, "limits", "must be a section: [limits]")
    for k, v in ul.items():
        if k not in ("session", "day"):
            _bad(p, text, f"limits.{k}", "unknown limit (known: session, day)")
        if not _num(v):
            _bad(p, text, f"limits.{k}", "must be a number of US dollars above 0")
        limits[k] = float(v)
    for k in ("session", "day"):                        # launcher environment wins, as documented for the ledger
        raw = os.environ.get(f"OBL_LIMIT_{k.upper()}")
        if raw:
            try:
                v = float(raw)
            except ValueError:
                v = 0
            if not _num(v):
                raise UserError(f"OBL_LIMIT_{k.upper()} must be a number of US dollars above 0")
            limits[k] = v

    notify = {}
    ua = doc.get("approvals", {})
    if not isinstance(ua, dict):
        _bad(p, text, "approvals", "must be a section: [approvals]")
    for k, v in ua.items():
        if k not in ("notify", "notify_resolved"):
            _bad(p, text, f"approvals.{k}", "unknown setting (known: notify, notify_resolved)")
        if not (isinstance(v, list) and v and all(isinstance(x, str) and x and "\0" not in x for x in v)):
            _bad(p, text, f"approvals.{k}", 'must be a list of strings such as ["/usr/bin/notify-send", "obl"]')
        if not v[0].startswith("/") or not os.access(v[0], os.X_OK) or not os.path.isfile(v[0]):
            _bad(p, text, f"approvals.{k}", f"the first item must be the absolute path of a program that exists ({v[0]!r})")
        notify[k] = list(v)

    ur = doc.get("roles", {})
    if not isinstance(ur, dict):
        _bad(p, text, "roles", "must hold sections such as [roles.main]")
    for r, v in ur.items():
        if r not in role_names:
            _bad(p, text, f"roles.{r}", f"unknown role (known: {', '.join(role_names)})")
        if not isinstance(v, dict) or not set(v) <= {"model", "effort"}:
            _bad(p, text, f"roles.{r}", "only model and effort can be set")
        cur = dict(profile["roles"].get(r) or {})
        if "model" in v and v["model"] != cur.get("model"):
            if v["model"] not in profile["models"]:
                _bad(p, text, f"roles.{r}.model", f"no such model in {pp.name} (known: {', '.join(profile['models'])})")
            cur["model"] = v["model"]
        if "effort" in v:
            cur["effort"] = v["effort"]
        efforts = profile["models"][cur["model"]].get("efforts", [])
        if cur.get("effort") and cur["effort"] not in efforts:
            _bad(p, text, f"roles.{r}.effort", f"{cur['effort']!r} isn't offered by {cur['model']} (known: {', '.join(efforts) or 'none'})")
        profile["roles"][r] = cur
    profile["limits"] = limits
    return Settings(profile, name, pp, theme, savers, limits, notify.get("notify"), notify.get("notify_resolved"))


def ensure_example(paths: Paths):
    """First run only: a commented example. An existing file is never touched."""
    private_dir(paths.config)
    if not os.path.lexists(paths.settings):
        atomic_write(paths.settings, EXAMPLE.format(name=NAME))
