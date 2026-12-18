# Obliterate (`obl`)

Obliterate is a coding agent for the terminal that runs in a sandbox and stops at a spend limit. The command is `obl`.

It is a small patch series over [OpenCode](https://github.com/anomalyco/opencode) v2.5.1 (MIT) plus a Python launcher, a spend ledger, two brokers and a few plugins. The launcher starts OpenCode inside a [bubblewrap](https://github.com/containers/bubblewrap) sandbox with no network access of its own. The only way out is a model bridge that holds your API key and counts every request against your spend limits.

It currently defaults to [abliteration.ai](https://abliteration.ai). Any OpenAI-compatible Chat Completions API can be described in a small file in `providers/`; see "Other providers" below.

## Status

Early version (0.1.0), Linux only (x86-64 build). Expect rough edges. Only the default provider has been tried against its real API; everything else has been tested against a local stub.

## Requirements

- Linux with unprivileged user namespaces enabled and `kernel.yama.ptrace_scope` at 1 or higher (`obl doctor` checks both).
- `bwrap` (bubblewrap), `socat`, `setpriv` (util-linux), `git`, Python 3.11 or newer.
- To build: [Bun](https://bun.sh) 1.4.4 or newer (1.4.5 was used), `git`, `curl`, `sha256sum` and network access.
- An API key for your provider.

## Build and install

From a clone of this repository:

```
scripts/fetch-upstream.sh          # clones OpenCode v2.5.1 into upstream/ and checks the commit
scripts/apply-patches.sh           # applies patches/ to upstream/
scripts/fetch-parsers.sh           # downloads syntax grammars into assets/parsers/, checked against SHA256SUMS
export PATH="$HOME/.bun/bin:$PATH"
(cd upstream && bun install)
(cd upstream/packages/cli && bun run script/build.ts --single --skip-install --skip-web-ui)
scripts/install.sh                 # installs for your user under ~/.local
```

`install.sh` puts the command at `~/.local/bin/obl`, so make sure that folder is on your `PATH`. `scripts/install.sh --uninstall` removes the command and the installed program but keeps your settings, keys, projects, memory and spend history. More detail, including how the patches are organised, is in [docs/build.md](docs/build.md).

## First run

```
cd your-project
obl key set        # asks for the API key without showing it
obl
```

`obl key set` saves a key for the current project; `obl key set --default` saves one for all projects that have none. The key is stored in a private file and never enters the sandbox. If you prefer, put it in `ABLIT_KEY` in your environment instead. Run `obl doctor` if something is missing, and `obl --help` for the other commands (`obl run "message"` for a single turn, `obl spend` for what has been spent, `obl approve` in a second terminal to answer requests for more access).

obl starts in the git root of the current folder, or in the folder itself if it is not in a repository.

## Configuration

Settings are read once at launch from `~/.config/obl/config.toml`. A commented example is written on the first run. You can set the provider, theme, the token savers, the spend limits and the model and reasoning effort for each role:

```toml
provider = "abliteration"

[limits]
session = 0.50     # US dollars
day = 1.00

[roles.main]
effort = "low"
```

Instructions that apply to every project go in `~/.config/obl/AGENTS.md`. The limits can also be set per launch with `OBL_LIMIT_SESSION` and `OBL_LIMIT_DAY`. The interface cannot change the settings, because the configuration is read-only inside the sandbox. See [docs/launcher.md](docs/launcher.md) for the full command list and [docs/meter-and-roles.md](docs/meter-and-roles.md) for roles, limits and the spend ledger.

### Other providers

A provider is a TOML file. To add one, copy `providers/abliteration.toml` to `~/.config/obl/providers/myprovider.toml`, then edit:

- `[provider]`: `id`, `name`, `package` (keep `@ai-sdk/openai-compatible`), `base_url` (https, or http for a server on your own machine) and `env`, the environment variable that may hold the key. Add `cache_header` only if the provider documents a cache-hint header.
- `[models."<id>"]`: `context`, `output`, optionally `efforts`, and `cost` per million tokens (`input`, `output`, `cache_read`, `cache_write`). The prices drive the spend limits, so they must be right.
- `[roles.*]`: which model and reasoning effort each of main, scout, worker, verify, escalate and utility uses.

Then set `provider = "myprovider"` in `config.toml` and run `obl key set` again; a saved key is tied to its provider and is never sent to another one. Only the default provider has been tried against its real API. A profile for another API is untested and may need changes, for example in how reasoning effort or usage is reported.

## How the safety works

- **Sandbox.** The whole OpenCode process tree runs in a bubblewrap sandbox: new user, process and network namespaces, a read-only view of the system, and write access only to the project folder and obl's own per-project data folders. Your home directory, SSH agent, desktop services and other projects are not visible.
- **Key and spend.** The API key lives only in the launcher, outside the sandbox. A model bridge there forwards chat requests and nothing else. A spend ledger checks every request against a per-session and a per-day limit (default $0.50 and $1.00) before it is sent.
- **Git.** The agent can stage and commit, but commits land on a separate branch named `obl/<session>`. Your branch, index and working tree are not touched. `.git` and similar control folders (`.claude`, `.vscode`, ...) are protected: existing ones are read-only inside the sandbox, and new ones are moved out to a quarantine folder (never deleted). obl also makes the project files that your git settings run (aliases, filters, helpers) read-only for the session, and warns at start when it can't tell which files a setting runs.
- **More access.** If a command needs network access, the agent asks. You answer in a second terminal with `obl approve`; the sandbox cannot fake that prompt. An approved command runs inside the same sandbox, with network access added.
- **Secret files.** Files such as `.env`, private keys and credential files anywhere in the project are hidden from the agent. Which files is decided at launch, so a secret created during a session stays visible until the next start.
- **Switched off.** Background services, remote access, plugin and MCP installs from the command line, and automatic updates.

The design is described in [docs/sandbox-design.md](docs/sandbox-design.md), [docs/approvals.md](docs/approvals.md) and [docs/git-broker.md](docs/git-broker.md).

## Limits

- **No web tools.** There is no network inside the sandbox, so web search and fetch are removed. Anything that needs network access has to be approved or done by you.
- **The project is writable.** The agent can change anything in the project, including build scripts, tests and source that you may later run outside obl. Review its diffs before you do.
- **Spend limits are estimates.** The provider's tokenizer is not public, so a request's price is only known after the reply. Spend can exceed a limit by up to 1.5 times ($0.75 per session and $1.50 per day at the defaults). Set a spend cap on your key at the provider as well; that is the real backstop. The ledger's reasoning is in [docs/meter-and-roles.md](docs/meter-and-roles.md).
- **One session per project,** and none in overlapping projects. obl also refuses to run in your home folder, in system folders, and in the checkout it runs from (install first).
- **No writes outside the project,** even with approval. The agent will ask you to do that step yourself.
- **Approved git operations are not run yet.** Operations that need your approval, such as `push`, `checkout` or `reset`, are refused with an explanation even if you would approve them.
- **Nested folders during a session.** For a brief moment a `.git` folder the agent plants in a subfolder exists before it is moved away, so avoid running git or similar tools in subfolders of the project while a session runs.
- Tools installed in your home (`~/.cargo`, `~/.bun`, ...) are not visible to the agent.
- Not a defence against kernel or bubblewrap vulnerabilities. See [SECURITY.md](SECURITY.md).

## Documentation

- [docs/build.md](docs/build.md): building, the patch series, running against a stub provider
- [docs/launcher.md](docs/launcher.md): commands, how a session starts and ends
- [docs/meter-and-roles.md](docs/meter-and-roles.md): roles, provider profiles, the spend ledger
- [docs/memory-and-savers.md](docs/memory-and-savers.md): project memory and token savers
- [docs/sandbox-design.md](docs/sandbox-design.md), [docs/approvals.md](docs/approvals.md), [docs/git-broker.md](docs/git-broker.md), [docs/ui.md](docs/ui.md)
- [docs/upstream-inventory.md](docs/upstream-inventory.md): notes on the OpenCode code that obl builds on

## Tests

The tests use a local stub provider and never call a real API. For example: `timeout 300 python3 tests/ledger/test_ledger.py`, `timeout 580 tests/meter/run.sh`, `timeout 600 tests/plugins/run.sh`. The meter, plugin and launcher tests need the built binary.

## Licence and credits

Copyright (c) 2026 xanman04. All rights reserved. No licence is granted for this project's own code at this time.

The parts of OpenCode that are quoted in `patches/`, and the ansi-regex pattern used by the `obl-lean` plugin, stay under their MIT licences; see [NOTICE](NOTICE).

Obliterate is not affiliated with or endorsed by OpenCode or abliteration.ai.
