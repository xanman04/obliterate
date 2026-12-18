# Security policy

## Reporting a problem

Please report security problems privately, using GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue or pull request for a vulnerability.

A useful report says which version you ran (`obl --version`), what you did, what you expected to be blocked and what happened instead. A minimal way to reproduce it helps. Never include a real API key.

This is an early, small project. There is no fixed response time and there is no bounty, but reports are read and taken seriously.

## What is in scope

Problems in obl's own code and configuration that break something it promises:

- **The sandbox:** code running inside it that can read or write outside the allowed folders, reach a network or a local service, see the API key, signal or inspect processes outside, or change protected control folders (`.git`, `.claude`, `.vscode` and similar) in the project.
- **The model bridge and the spend ledger:** the key leaking to the sandbox, a log or an error message; a request that gets past the ledger; real spend above 1.5 times a limit when the assumptions listed in [docs/meter-and-roles.md](docs/meter-and-roles.md) hold.
- **Approvals and brokers:** a request that is granted without the user's answer in `obl approve`, a change to the user's branch, index or working tree through the git broker, or an approved action that is wider than what was shown.
- **Installation and downloads:** `scripts/install.sh`, `scripts/fetch-upstream.sh`, `scripts/fetch-parsers.sh` and `scripts/apply-patches.sh` installing or running something unverified, or touching files they should not.
- **The plugins** (`obl-meter`, `obl-memory`, `obl-lean`) writing outside their folders or following links out of them.

## What is not in scope

- **Anything the project documents as a limit** (see the README): the project folder being writable, so that the agent can change code you later run; spend limits being estimates that may be exceeded by up to 1.5 times; missing web tools; one session per project.
- **Vulnerabilities in the kernel, bubblewrap, Python, Bun, socat or git** themselves. The sandbox relies on them. Report those to their own projects.
- **Vulnerabilities in OpenCode** that obl does not change. Report them to [OpenCode](https://github.com/anomalyco/opencode). If a patch in `patches/` introduces or exposes the problem, it is in scope here.
- **The model provider:** what it does with the context you send, its billing, or its availability.
- **An attacker who already runs code as your user outside the sandbox.** That user can read your keys and settings directly.
- **Model behaviour,** such as wrong or harmful suggestions and prompt injection by itself. It is in scope only if it leads to one of the failures above.
- **Unsupported setups:** other operating systems, running as root, running with user namespaces or the checks in `obl doctor` disabled, or editing the installed files.
- Reports from automated scanners without a demonstrated effect on the points above.

## Supported versions

Only the latest commit on the default branch is supported.
