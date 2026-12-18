# Building and running obl

obl is OpenCode v2.5.1 (commit `d98c6c183c72d0f9aa66108721b2a27c04936df2`, cloned into `upstream/`) plus a small ordered patch series in `patches/`. The build needs [Bun](https://bun.sh) 1.4.4 or newer (1.4.5 was used). No shell profile is edited: put Bun on `PATH` for the commands below.

## Install and build

    export PATH=$HOME/.bun/bin:$PATH
    scripts/fetch-upstream.sh                 # shallow clone of tag v2.5.1 into upstream/, commit checked
    scripts/apply-patches.sh                  # applies patches/ to upstream/ in order
    scripts/fetch-parsers.sh                  # syntax grammars into assets/parsers/ (needs the patched upstream/)
    (cd upstream && bun install)              # about 1500 packages
    (cd upstream/packages/cli && bun run script/build.ts --single --skip-install --skip-web-ui)
    # -> upstream/packages/cli/dist/cli-linux-x64/bin/obl
    scripts/install.sh                        # optional: install for your user (see docs/launcher.md)

Notes:
- `fetch-upstream.sh` clones into a temporary folder and moves it into place only when the commit matches, so a failed download leaves nothing behind and you can simply run it again. It stops if `upstream/` already exists.
- `bun install` prints "Blocked 3 postinstalls" (not needed for the CLI). Its husky step sets `core.hooksPath` in `upstream/.git/config` only.
- `--skip-web-ui` skips the web UI assets; the terminal interface does not need them. The build needs network only for what `bun install` already fetched.
- Without `OPENCODE_VERSION` the build channel is `obl` (patch 0001) and the version is `0.0.0-obl-<timestamp>`.
- To run from source without building: `bun run --cwd upstream/packages/cli src/index.ts <args>`.
- `scripts/fetch-parsers.sh` checks every download against `assets/parsers/SHA256SUMS` before it installs it, and refuses a mismatch, a file that is not in the sums, and a failed download. `--verify` only checks the files already present. `--update-sums` fetches everything again and rewrites the sums; use it deliberately and look at the change. See `assets/parsers/LICENSES.md` for the licences of the grammars.

## Patch series

`patches/` is applied in order with no commits in `upstream/`. There is no 0002: the early placeholder logo patch was folded into 0005.

| patch | what |
|---|---|
| 0001-name-and-paths | app name `obl` for config, data, state and cache folders (`packages/util/src/global.ts`); build outputs binary `obl`, CLI name and user agent (`build.ts`); default channel `obl`, so it gets its own service file `service-obl.json`, port 0xC0E0 (49376), database `obl.db` and service user name `obl`; the auto-update policy defaults to `disable` |
| 0003-defaults | `OBL_BUNDLE_DIR` points at obl's bundle folder (`plugins/`, `themes/`): it is used as the system config folder (plugins load from it) and as the first theme folder; the default theme is `obl` (falls back to `opencode` when no `obl` theme exists); the Linux system folder `/etc/opencode` becomes `/etc/obl`. No provider is hardcoded: providers come from config files |
| 0004-project-config-dirs-off | with `OBL_DISABLE_PROJECT_CONFIG_DIRS=1`, configuration, plugins, commands, agents and MCP or formatter commands found inside the project tree (`.opencode`, `.claude`, `.agents`, `opencode.json`) are not loaded; project instructions (`AGENTS.md`) still are |
| 0005-brand-and-home | `packages/tui/src/brand.ts` reads `config/brand.json` (name, command, tagline, logo) at build time; wordmark and tagline on the home screen, window title, update, crash and permission strings, no docs link, no upstream onboarding text; the CLI help description and the binary and command name come from `brand.json` |
| 0006-bundle-tui-plugins | TUI plugin discovery also scans `$OBL_BUNDLE_DIR/plugins` (loads `plugins/obl-ui`) |
| 0007-offline-parsers-and-catalogue | `parsers-config.ts` reads grammars and queries from `$OBL_BUNDLE_DIR/parsers` when set (no download); the models.dev catalogue fetch is off when `OBL_SANDBOX=1` |
| 0008-conversation-layout | greyscale conversation layout: header with skull (`component/header.tsx`, `OBL_LOGO`), `working-line.tsx`, home route, user, assistant and tool rows, the prompt between two rules, inverse toasts and errors, no sidebar, the tab strip hidden with one session, tool calls listed individually |
| 0009-start-screen-polish | start-screen hint line, footer and permission-dialog wording |

Kept as upstream: the `OPENCODE_*` environment prefix, `@opencode/*` package names, the `opencode.json(c)` config file names and many user-visible strings (for example `obl --help` still says "OpenCode command line interface").

Workflow for a change: edit in `upstream/`, then `git -C upstream diff > patches/NNNN-name.patch`, `git -C upstream checkout -- .`, and run `scripts/apply-patches.sh` to check that the series still applies. The script refuses a dirty tree or a HEAD that is not the pinned commit, applies each patch in order, and undoes the ones already applied (newest first) before exiting non-zero if one fails.

## Helper files

- `scripts/apply-patches.sh [dir]`: described above.
- `scripts/make-bundle.sh [dir]`: builds obl's bundle folder (default `dist/bundle`) with `themes/` (symlinks to `theme/*.json`), `plugins/` (symlinks to `plugins/*`) and `parsers` (a link to `assets/parsers`). `OBL_BUNDLE_DIR` points at it. It is for running the engine outside the sandbox during development: the launcher makes its own per-session copy.
- `scripts/gen-config <profile|name> [--base-url URL] [-o FILE]`: turns a provider profile into an engine config (docs/meter-and-roles.md).
- `scripts/install.sh`: installs for the current user (docs/launcher.md).
- `theme/obl.json`, `theme/obl-light.json`: the greyscale themes, built by `theme/build_themes.py`.

## Run against the stub provider (no real API)

The stub in `tests/stub_provider/` answers like an OpenAI-compatible API, locally and for free. Scenarios are `echo` and `tool` among others (`tests/stub_provider/README.md`).

    # 1. the stub, on a free port
    PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
    timeout 590 python3 tests/stub_provider/server.py --port $PORT --scenario echo &
    # 2. a config for it, and throwaway folders for everything the engine writes
    D=$(mktemp -d); mkdir $D/{config,data,state,cache,work}
    scripts/gen-config stub --base-url http://127.0.0.1:$PORT/v1 -o $D/config/opencode.jsonc
    scripts/make-bundle.sh $D/bundle
    # 3. a headless run
    export OPENCODE_CONFIG_DIR=$D/config XDG_DATA_HOME=$D/data XDG_STATE_HOME=$D/state XDG_CACHE_HOME=$D/cache \
           OPENCODE_DISABLE_CLAUDE_CODE=1 OPENCODE_DISABLE_MODELS_FETCH=1 STUB_API_KEY=dummy OBL_BUNDLE_DIR=$D/bundle
    cd $D/work
    timeout 120 /path/to/upstream/packages/cli/dist/cli-linux-x64/bin/obl run --standalone --auto --format json "your prompt"

Expected: a `step_start` event, a `text` event with `Echo: your prompt`, and a `step_finish` event with `reason: stop`. Restart the stub with `--scenario tool` to see a tool call. `--standalone` uses a private server, so no background service is started. Stop the stub when done (`kill %1`).

## Tests

Each suite starts its own stub on a free port and writes scratch files under `.dev/` (git-ignored).

| command | needs the built binary |
|---|---|
| `timeout 300 python3 tests/stub_provider/test_server.py` | no |
| `timeout 300 python3 tests/ledger/test_ledger.py` | no |
| `timeout 400 python3 tests/ledger/test_regressions.py` | no |
| `timeout 300 python3 tests/ledger/test_obl_e2e.py` | yes |
| `timeout 580 tests/meter/run.sh` | yes |
| `timeout 600 tests/plugins/run.sh` | yes |
| `timeout 590 python3 tests/launcher/test_launcher.py [group ...]` and `tests/launcher/test_install.py` | yes |

None of them reads an API key or calls a real API. `scripts/probe_live.py` and `scripts/probe_reasoning.py` do call the real API and cost money; they refuse to run without `--live`, and they are only needed to record new fixtures in `tests/replay/probe/`.

## Not covered

`/etc/obl` as a system config folder and `OBL_BUNDLE_DIR` as a theme source are described from reading the code; loading plugins from the bundle is exercised by the tests.
