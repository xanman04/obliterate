# The `obl` command

## Use

```
obl                      start in the current project (git root, else the folder)
obl run "message"        one turn without the interface
obl key set [--default]  key for this project, or for all projects without their own
obl approve              second terminal: answer the agent's requests for network or writes elsewhere
obl spend                what was spent; `obl spend approve --day` (or --session ID) goes past a limit
obl doctor | projects | --version | --help
```

From a checkout, run `bin/obl`. To install: `scripts/install.sh` (`--uninstall` keeps settings, keys, projects and the ledger).

**Keys.** The provider gives each key its own spend limit and usage report; that is the only thing a separate key changes. Project context (sessions, memory) belongs to the folder, not to the key. Order: project key, default key, the profile's variable in your environment (`ABLIT_KEY`). A saved key remembers its provider and is never sent to another one.

**Settings.** `~/.config/obl/config.toml` (a commented example is written on first run): `provider`, `theme`, `savers` (or a `[savers]` section), `[limits]`, `[roles.<role>]`. Own providers: a profile in `~/.config/obl/providers/<name>.toml`. Instructions for every project: `~/.config/obl/AGENTS.md`. All of it is read at launch; the interface can't change it, because the configuration is read-only in the sandbox.

**Switched off** with an explanation: `serve`, `service`, `reload`, `pair`, `machine`, `acp`, `upgrade`, `uninstall`, `auth`, `login`, `--server`, `plugin add|update|remove|check`, `mcp add|auth|logout`. Web tools are removed from the agents, since there is no network.

**Refused folders:** anything that contains your home, system folders, folders that overlap obl's own data, and the checkout obl itself runs from (the agent could rewrite its own launcher; install first). One session per project, and none in overlapping projects: two sandboxes can't guard the same files.

## How a session works

```
obl (launcher)    real terminal, model bridge + ledger (a thread; the key exists only in this process), supervision
 ├ guardian       forked before the key is read; cleans up if the launcher is killed
 ├ approval       prototypes/sandbox/approval/approval-service.py
 ├ broker         launcher/broker.py: git (broker-git.py) and escalation (escalation-broker.py) on one socket
 └ runner         prototypes/sandbox/obl-sandbox-run: watcher + bwrap
     └ inner.py   first process in the sandbox; own session, own terminal
         └ engine interface + private server + tools
```

- **Start order:** project lock, guardian, key, bridge, approval service, broker, health checks, runner. Any failure stops the launch.
- **Terminal:** the launcher owns the real one and gives the sandbox a separate pty. `inner.py` moves the engine into its own session before any untrusted code runs. That isn't cosmetic: in a shared process group, `kill -KILL 0` inside the sandbox would kill the runner and watcher outside it and skip the final sweep. A test covers this.
- **Ctrl+Z** stops the job as usual. The host side keeps running, so the watcher never looks stale.
- **End:** engine asked to stop (3 s), then killed; after 6 s the sandbox's init is killed. The runner then does its final sweep. A reply that was cut off is read to the end (up to 30 s) so it is billed at its real price.
- **Launcher killed:** the guardian does the same, keeps the pty readable so the runner can finish, and restores the terminal. If everything dies at once (power loss), the next start in that project removes the empty protective folders recorded in `placeholders.json`, and only those.

**Files.** Runtime: `$XDG_RUNTIME_DIR/obl/<session>/` (0700, removed at exit); only `mnt/` (generated config, bundle) and `status/` (this session's spend and the number of waiting approvals) are mounted, read-only. Syntax grammars (`assets/parsers/`) are mounted in place, read-only. Logs: `~/.local/state/obl/logs/`. Per user: settings and keys in `~/.config/obl/` (`config.toml`, `providers/`, `AGENTS.md`, `keys/`), projects (sessions, memory) and global memory in `~/.local/share/obl/`, and the spend ledger, logs and quarantined entries in `~/.local/state/obl/`. Installed versions are in `~/.local/share/obl/versions/` (`scripts/install.sh`).

**For development:** `OBL_ENGINE=FILE` uses another engine binary, `OBL_TIMING=1` prints start times, `--test-home DIR` (first argument) uses a throwaway home.

## Limits

- Git operations that need your approval (checkout, push, ...) are refused with an explanation. They don't reach the approval pane yet, because nothing can run them safely after a yes.
- Tools in your home (`~/.bun`, `~/.cargo`) aren't visible to the agent.
- If a helper dies during a session, its requests are refused and you're told at the end; it isn't restarted.

## Tests

`tests/launcher/test_launcher.py [group ...]` and `tests/launcher/test_install.py`, with the stub provider and throwaway homes in `$OBL_TEST_DIR/launcher` (default `~/.cache/obl-tests/launcher`, outside the repository). They need the built engine. Run them with a time limit, for example `timeout 590 python3 tests/launcher/test_launcher.py`.
