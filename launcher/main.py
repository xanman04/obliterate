"""Command line of the launcher."""
from __future__ import annotations

import json
import os
import sys
import time

from . import VERSION, common
from .common import APP_ROOT, BRAND, CMD, NAME, UserError, atomic_write, private_dir, say, visible

HELP = f"""{NAME} {VERSION}{' - ' + BRAND['tagline'] if BRAND['tagline'] else ''}

  {CMD} [folder]               start in the current project (its git root, else the folder itself)
  {CMD} --continue             continue the last session in this project (-c)
  {CMD} --session ID           continue one session (-s); list them with: {CMD} session list
  {CMD} run "message"          one turn without the interface; add --auto to allow everything the sandbox allows
  {CMD} mini                   minimal interactive interface

  {CMD} key set|show|remove    API key for this project (--default: for all projects without one)
  {CMD} spend [status]         money spent today and in this project's sessions
  {CMD} spend approve ...      let spending go past a limit (see: {CMD} spend approve --help)
  {CMD} approve                answer the agent's requests for more access (run it in a second terminal)
  {CMD} doctor                 check that everything {NAME} needs is in place
  {CMD} projects               projects used so far

Settings: ~/.config/obl/config.toml   Instructions for every project: ~/.config/obl/AGENTS.md
Other engine commands pass through: models, stats, session, debug, api, plugin list, mcp list."""

# Engine commands that can't work, or would undo the design, when they run inside the per-session sandbox.
BLOCKED = {
    "serve": "every session has its own private server inside the sandbox; a shared one would bypass it",
    "service": "there is no background service: every session has its own private server",
    "reload": "there is no background service: every session has its own private server",
    "pair": "remote access needs a shared server and a network, and the sandbox has neither",
    "machine": "remote machines need a network, and the sandbox has none",
    "acp": "editor integration isn't supported in this version",
    "upgrade": "update by running scripts/install.sh from a newer checkout",
    "update": "update by running scripts/install.sh from a newer checkout",
    "uninstall": "run scripts/install.sh --uninstall (your data is kept)",
    "auth": f"keys stay outside the sandbox; use `{CMD} key`",
    "login": f"keys stay outside the sandbox; use `{CMD} key`",
}
BLOCKED_SUB = {("plugin", x): "plugins ship with the install; the configuration is read-only in a session" for x in ("add", "update", "remove", "check")}
BLOCKED_SUB |= {("mcp", x): "MCP servers can't be added from the command line in this version" for x in ("add", "auth", "logout")}
MODEL_COMMANDS = {None, "run", "mini"}                       # need a key
ENGINE_COMMANDS = MODEL_COMMANDS | {"models", "stats", "session", "debug", "api", "plugin", "mcp"}
VALUE_FLAGS = {"--session", "-s", "--prompt", "-p", "--log-level", "--completions"}   # root flags that take a value


def positionals(args: list[str]) -> list[int]:
    """Indexes of the words that aren't flags or flag values, up to `--`."""
    out, skip = [], False
    for i, a in enumerate(args):
        if skip:
            skip = False
        elif a == "--":
            break
        elif a.startswith("-") and a != "-":
            skip = a in VALUE_FLAGS
        else:
            out.append(i)
    return out


def engine_args(args: list[str]) -> tuple[str | None, str | None, list[str]]:
    """-> (subcommand or None for the interface, folder or None, args for the engine). Raises for blocked ones."""
    for a in args[: args.index("--") if "--" in args else len(args)]:
        if a == "--server" or a.startswith("--server="):
            raise UserError("--server isn't available: each session uses its own private server inside the sandbox")
    pos = positionals(args)
    if not pos:
        return None, None, ["--standalone", *args]
    i = pos[0]
    word = args[i]
    sub = args[pos[1]] if len(pos) > 1 else None
    why = BLOCKED.get(word) or BLOCKED_SUB.get((word, sub))
    if why:
        raise UserError(f"`{CMD} {word}{' ' + sub if word not in BLOCKED else ''}` is switched off: {why}")
    if word in ENGINE_COMMANDS:
        if word in ("run", "mini"):
            args = args[: i + 1] + ["--standalone"] + args[i + 1:]
        return word, None, args
    if os.path.isdir(word):
        return None, word, ["--standalone", *args[:i], *args[i + 1:]]
    raise UserError(f"{visible(word)!r} is neither a command nor a folder. To send a message: {CMD} run \"...\". See {CMD} --help.")


def load_roles() -> dict:
    return json.loads((APP_ROOT / "config" / "roles.json").read_text())


def start(args: list[str], paths) -> int:
    from . import keys, session, settings
    sub, folder, argv = engine_args(args)
    project = common.find_project(folder)
    common.check_project(project, paths)
    settings.ensure_example(paths)
    roles = load_roles()
    s = settings.load(paths, list(roles["roles"]))
    needs_key = sub in MODEL_COMMANDS and not {"--help", "-h"} & set(argv)
    key = keys.resolve(paths, project, s)                    # checked early for the message; the value is read again
    if needs_key and key is None:                            # after the guardian has forked
        raise UserError(keys.missing_message(s), 3)
    label = key.label() if key else "no key"
    del key
    meta_file = project.dir(paths) / "project.json"
    try:
        meta = json.loads(meta_file.read_text())
    except (OSError, ValueError):
        meta = {}
    first = not meta
    private_dir(project.dir(paths))
    meta = {"id": project.id, "path": str(project.root), "created": meta.get("created", time.time()), "last_used": time.time()}
    atomic_write(meta_file, json.dumps(meta))
    if first and needs_key:
        say(f"first launch in {visible(str(project.root))}: using {label}" +
            ("" if label.startswith("this project") else f" (give this project its own with `{CMD} key set`)"))

    def get_key():
        k = keys.resolve(paths, project, s)
        return k.value if k else "none"
    ses = session.Session(project, paths, s, roles, get_key, argv)
    rc = ses.run()
    if os.environ.get("OBL_TIMING") == "1":
        say("timing: " + ", ".join(f"{n} {t * 1000:.0f} ms" for n, t in ses.timing))
    return rc


def approve(args, paths) -> int:
    from . import session
    live = [(d, i) for d, i, alive in session.sessions(paths) if alive]
    if args[:1] == ["--help"]:
        print(f"usage: {CMD} approve [session-id | project folder]")
        return 0
    if args:
        want = os.path.realpath(args[0])
        live = [(d, i) for d, i in live if d.name == args[0] or i.get("root") == want]
    if not live:
        raise UserError(f"no running {NAME} session{' matches that' if args else ''}. Start {CMD} in a project first, then run this in a second terminal.", 1)
    if len(live) > 1:
        raise UserError("several sessions are running; pick one:\n" +
                        "\n".join(f"  {CMD} approve {d.name}    {visible(str(i.get('root')))}" for d, i in live), 1)
    pane = common.SANDBOX_DIR / "approval" / "obl-approve"
    os.execv(sys.executable, [sys.executable, "-I", str(pane), "--dir", str(live[0][0] / "approve")])


def spend(args, paths) -> int:
    """Approvals are the ledger's own command; the status is its status.json in words."""
    from . import session
    if args[:1] == ["approve"]:
        if len(args) == 1:
            live = [d.name for d, _, alive in session.sessions(paths) if alive]
            if len(live) != 1:
                raise UserError(f"say what to approve: {CMD} spend approve --day (today's limit) or --session ID" +
                                ("".join(f"\n  running: {x}" for x in live)), 1)
            args = ["approve", "--session", live[0]]
        sys.path.insert(0, str(APP_ROOT / "launcher"))
        import ledger as L
        sys.argv[0] = f"{CMD} spend"                     # for the usage text
        return L.main(["--dir", str(paths.ledger), *args])
    if args not in ([], ["status"], ["status", "--json"]):
        raise UserError(f"usage: {CMD} spend [status [--json]] | approve [--session ID | --day]")
    try:
        text = (paths.ledger / "status" / "status.json").read_text()
        doc = json.loads(text)
    except FileNotFoundError:
        print("nothing spent yet")
        return 0
    except (OSError, ValueError) as e:
        raise UserError(f"can't read the spend status: {type(e).__name__}", 1)
    if args[-1:] == ["--json"]:
        print(text)
        return 0
    lim, same_day = doc["limits"], doc["day"] == time.strftime("%Y-%m-%d")
    note = {"warn": "  (close to the limit)", "blocked": "  (limit reached)"}
    print(f"today      ${doc['day_spent'] if same_day else 0:.4f} of ${lim['day']:.2f}{note.get(doc.get('day_level'), '') if same_day else ''}")
    live = {d.name: i for d, i, alive in session.sessions(paths) if alive}
    for sid, v in list(doc.get("sessions", {}).items())[:8]:
        print(f"session    ${v['spent']:.4f} of ${lim['session']:.2f}  {visible(sid)}{note.get(v.get('level'), '')}{'  [running]' if sid in live else ''}")
    return 0


def projects(paths) -> int:
    from . import session
    running = {i.get("project") for _, i, live in session.sessions(paths) if live}
    rows = []
    for f in (paths.projects.glob("*/project.json") if paths.projects.is_dir() else ()):
        try:
            m = json.loads(f.read_text())
            rows.append((m["last_used"], m["id"], m["path"]))
        except (OSError, ValueError, KeyError):
            continue
    if not rows:
        print(f"no projects yet; run {CMD} in a folder")
    for t, pid, path in sorted(rows, reverse=True):
        flags = [x for x, on in (("running", pid in running), ("own key", (paths.keys / pid).exists()),
                                 ("folder gone", not os.path.isdir(path))) if on]
        print(f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(t))}  {visible(path)}{'  [' + ', '.join(flags) + ']' if flags else ''}")
    return 0


def dispatch(args: list[str], paths) -> int:
    cmd = args[0] if args else None
    if cmd in ("--help", "-h", "help"):
        print(HELP)
        return 0
    if cmd in ("--version", "-v", "version"):
        print(f"{NAME} {VERSION}")
        return 0
    if cmd == "approve":
        return approve(args[1:], paths)
    if cmd == "spend":
        return spend(args[1:], paths)
    if cmd == "projects":
        return projects(paths)
    if cmd == "doctor":
        from . import doctor
        return doctor.run(paths)
    if cmd == "key":
        from . import keys, settings
        s = settings.load(paths, list(load_roles()["roles"]))
        return keys.command(args[1:], paths, None if "--default" in args else common.find_project(), s)
    return start(args, paths)


def main(argv: list[str]) -> int:
    os.umask(0o077)
    test_home = None
    if argv[:1] == ["--test-home"] and len(argv) > 1:        # tests and the installer only; first argument or nothing
        test_home, argv = argv[1], argv[2:]
    try:
        return dispatch(argv, common.make_paths(test_home))
    except UserError as e:
        say(str(e))
        return e.code
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 1
