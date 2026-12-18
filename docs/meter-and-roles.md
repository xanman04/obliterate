# Roles, provider profiles and the config generator

## Files

- `providers/abliteration.toml`, `providers/stub.toml`: provider profiles (base URL, package, key env var, models with limits and prices per 1M tokens, role -> model + reasoning effort, meter limits).
- `config/roles.json`: the shared role definitions (system prompt, mode, permissions, step limit, description). Same for every provider.
- `scripts/gen-config <profile|name> [--base-url URL] [-o FILE]`: Python stdlib (tomllib). Merges a profile and the roles into an OpenCode config (JSON, accepted as `opencode.jsonc`).

Switching provider means adding a profile with the same role names; no code changes. Your own profiles go in `~/.config/obl/providers/<name>.toml` and are selected with `provider = "<name>"` in `~/.config/obl/config.toml` (docs/launcher.md).

## What the generated config contains

- `providers.<id>`: `@ai-sdk/openai-compatible`, `settings.baseURL`, `env` (`ABLIT_KEY` for abliteration), models with `limit`, `cost {input, output, cache{read,write}}` and `capabilities.reasoning.effort` (this is what makes OpenCode build the effort variants; `#low` etc. in a model selection picks one).
- The provider id for abliteration.ai is `abliteration-ai`, the id of the bundled models.dev entry. The bundled catalogue is used only for the id and key variable; its Large v2 price is out of date and it has no Flash v2, so models and prices come from the profile. `compatibility.supportsPromptCacheKey = true` is set explicitly, so `prompt_cache_key` (the root session id, shared by child sessions) is sent for any profile.
- `agents`: main, scout, worker, verify, escalate, utility; `default_agent: main`; top-level `model` = main's model.
- The hidden built-in agents `title`, `summary` and `compaction` are pointed at the utility model (Flash v2, effort none). That is how titles and compaction use the cheap model.
- `experimental.home_memory: false` (OpenCode's daily memory-maintenance session spends tokens; obl-memory replaces it). `warming` is not set (off), because it sends paid keep-alive requests. `update: disable`, `share: disabled`, `automations: false`.
- `_obl.limits`, `_obl.provider` and `_obl.lean`: carried for obl-meter and obl-lean. The engine ignores the `_obl` key.
- Inside the sandbox (the launcher's mode), the web tools are denied for every role and a short note about the sandbox is added to the system prompt of every role except `utility`.

## Roles

| role | model, effort | mode | tools | steps |
|---|---|---|---|---|
| main | Large v2, low | primary, default | all; may spawn scout/worker/verify/escalate | none |
| scout | Flash v2, none | subagent | read, grep, glob, shell (no edit/write); web tools only outside the sandbox | 15 |
| worker | Flash v2, low | subagent | all, no questions, no nested subagents | 40 |
| verify | Large v2, low | subagent | same read-only set as scout, no web; no edit/write | 25 |
| escalate | Large v2, high | subagent | all, no nested subagents | 40 |
| utility | Flash v2, none | hidden subagent | none (deny all) | 1 |

Delegation: main's prompt describes when to use each subagent, and the `subagent` tool lists agents by their `description`. Read-only is enforced by permissions (`*` deny, then allow list), the same pattern as upstream's `explore` agent. Note `shell` is allowed for scout and verify (they need `git log`, running tests); it is read-only by instruction only, so the sandbox (not the role) is what limits what it can change.

## What was checked

Against the local stub with the patched build: `obl run --standalone --auto --format json --agent scout "hello scout"`, and the same without `--agent`, compared with the stub's request log.

```
scout   : model abliterated-model-large-flash-v2, reasoning_effort none, tools [glob, grep, read, shell, webfetch, websearch]
default : model abliterated-model-large-v2, reasoning_effort low, tools [edit, glob, grep, question, read, shell, skill, subagent, webfetch, websearch, write, execute]
title   : model abliterated-model-large-flash-v2, reasoning_effort none, no tools (both runs)
prompt_cache_key = the session id in all requests
```

(That run was outside the launcher, so the web tools were still listed; in a launcher session they are removed.) Main's system prompt contained the role text and the scout description. The step cost reported for the scout run, 0.001741 for 1731 input and 5 output tokens, matches the Flash prices (1731 x 1/1M + 5 x 2/1M), so the engine picks up the profile prices.

## Known gaps

- A real subagent spawn (main calling `subagent`) and the per-role step limits were not exercised against the stub.
- The reasoning efforts listed per model come from the catalogue entries of similar models (Large: low, high, max; Flash: none, low, high, max). Check them against the provider's documentation.
- The output limit of 64000 in the abliteration profile is a placeholder.
- A role's `system` text is added to OpenCode's base prompt rather than replacing it (about 25k characters in the request log). Whether it should replace it has not been investigated.

## Meter: ledger (enforcement) + plugin (reporting)

A plugin cannot be the enforcement point: a retry resends an already approved request without firing `model.request` again; totals read once at startup would let N obl processes spend N x the limit; the model can edit `usage.jsonl` or the config through its own shell and write tools; and events and the request hook can race. **Enforcement therefore lives in the launcher's model bridge**, which runs outside the sandbox and sees every HTTP request and response, retries included. The plugin keeps reporting and attribution and is only an early, soft check.

### launcher/ledger.py and launcher/ledger_proxy.py (authoritative)
Python stdlib. `ledger.py` decides and keeps the books; `ledger_proxy.py` is the bridge the launcher imports (its interface is documented at the top of that file).

**Enforcement is estimate-based.** The provider's tokenizer is unpublished, so a request's price is only known after the reply. The hard backstop is the spend cap set on the key at the provider. Within that, every request gets two prices before it is sent:

| | input | output |
|---|---|---|
| `est`, what it probably costs | 3.5 bytes per token (2 for non-ASCII); a prefix the provider reported as cached in the last 10 minutes at the cache price | the whole output cap |
| `worst`, the most it can cost | one token per byte plus template overhead, nothing cached | the whole output cap |

Admission, in one step under the file lock, for the session and for the day:
1. settled spend + all open `est` (this request included) <= the limit;
2. settled spend + all open `worst` (this request included) <= **1.5 x the limit**.

A request whose conversation starts with a prompt the provider has already counted uses that reported count (at the full, uncached price) instead of one token per byte, so only the new messages are bounded by their bytes. That is what keeps long conversations usable: a 250 KB body on Large v2 has a `worst` of about $0.28 (output cap included) instead of about $0.85. The counts are in the ledger file, so they survive a restart.

**The bound.** A settled request is booked at its reported price, or at `worst` if the price is unknown, so real spend <= settled + open `worst` <= 1.5 x the limit at every moment: $0.75 per session and $1.50 per day at the default limits, whatever the sandbox sends. In normal use `est` is the rule that matters, and spend stops at or just under the limit. The bound rests on provider behaviour the ledger can't enforce:
- A0: the usage in a complete reply is what gets billed.
- A1: at most one token per byte, plus 32 per message, 64 per tool, 256 fixed. All nine recorded probes, rebuilt for the test, are below it.
- A2: the same prefix always counts the same number of tokens. As a second net, a remembered count is never taken as less than one token per 4 bytes, and all are forgotten as soon as a reply costs more than its `worst`. If a provider counted a prefix at next to nothing once and then billed it at one token per byte, spend could reach 1.5 x 4 = **6 x the limit**. Nothing the sandbox sends is known to cause that. A prompt that ends in an assistant message is never remembered, because a provider's template might count such a message only in part until something follows it.
- A3: **`max_tokens` bounds all billed output, reasoning included.** Measured on 2026-12-17 with `scripts/probe_reasoning.py` (recordings in `tests/replay/probe/09..11`): Large v2 at effort high and max, streamed and not, stopped with `completion_tokens == max_tokens == reasoning_tokens` and `finish_reason: length`. Limits of that evidence: Large v2 only (Flash v2 was not tested at high effort) and caps of 300 and 500 tokens. There is therefore no extra reasoning margin.
- A4: an error response isn't billed, except gateway timeouts (408, 504, 524), which are booked at `worst`.

A reply that costs more than its `worst` is booked as reported, marked `over` in the ledger and counted in `over_bound` in status.json: one of these is then wrong.

**The output cap** is rewritten in every request: at most what was asked for, the model's limit, what is affordable, and 25% of what is affordable (but the share never pushes it below 4096 while that is affordable). Below 256 tokens the request is refused. The share applies to output only; taking it of the whole reservation made long conversations impossible. The cap is sent as `max_tokens`, the field the probes used; `max_completion_tokens`, which OpenCode sends, is dropped.

**Parallel requests** are all admitted while they fit, later ones with smaller caps. A request that only running requests stand in the way of waits up to 60 s, then gets 429. At most 8 requests are at the provider at once per launcher; more wait up to 120 s.

**What is forwarded:** only `POST /v1/chat/completions`, as a re-serialised body in which every level has known fields only:
- the request: model, messages, tools, sampling settings, `response_format`, `reasoning_effort`, stream and cache hints. `n`, `best_of`, `logprobs`, web search, audio and custom templates are dropped (they bill outside the cap);
- each message: role, text content, `name`, `tool_calls`, `tool_call_id`, `reasoning_content`, `reasoning` (what OpenCode sends, see `lowerMessage` in upstream's `openai-chat.ts`). Images and files become a short note, because their price can't be bounded;
- each tool: functions only, with name, description, parameters and `strict`.

Duplicate keys, NaN/Infinity, unknown models or roles and bodies over 4 MB are refused. Streamed requests always ask for usage. An effort the profile doesn't list for the model becomes its lowest one. Of the request headers only `x-abliteration-session-id` is passed on. `GET /v1/models` is answered from the profile. Everything else is 403. Above 64 open connections a client gets a 429; above 96 it is disconnected.

**The key** is added by the bridge and never logged. It is removed from bodies and headers passed back, even when split across chunks; where a body is cut off, an ending that could be the start of the key is held back. A 401/403 from the provider is replaced by our own message, an error body that visibly breaks off (short of its length, or a reset) by a 502. An error body sent without a length can't be told apart from a cut one, so it is passed on with such an ending held back. https is verified (chain and host name); plain http only on loopback; redirects aren't followed.

**Interrupted replies.** The final usage comes last in a stream, so when the client leaves (Esc), the bridge keeps reading for up to 30 s to learn the real price. That can cost up to 30 s of extra output tokens, within the cap already reserved. A reply that still isn't finished, or that the provider cuts off, is booked at `worst` (or at its running usage, should that be higher) and its count isn't remembered.

**The ledger file:** `$OBL_LEDGER_DIR`, otherwise the real user's `~/.local/state/obl/ledger/ledger.jsonl` (from the password database; `$HOME` and `$XDG_STATE_HOME` are ignored because the sandbox redirects them). Append-only, `flock` around every check and settle, totals re-read from it every time, so all launchers share the day limit. A retry is a new request: checked and billed again.
- **Session** = the launcher-assigned id (`OBL_SESSION_ID`) given to the constructor. Ids in requests are ignored.
- **A launcher that dies** leaves its open reservations behind. They count as spent, at `worst`, because the requests may have been billed. They only count towards the day they were made and the session that made them: a later launcher run has its own session limit, and the day's share is gone at midnight. `obl spend approve --day` lifts it sooner.
- **Fail closed:** an unreadable, unwritable, replaced, shrunk or corrupt ledger gives 503. A line cut short by a crash is dropped (nothing was sent on the strength of it).

**Overrides, launcher side only:** `OBL_SPEND_OVERRIDE=1`, `OBL_LIMIT_SESSION` and `OBL_LIMIT_DAY` from the launcher's environment, and `obl spend approve --session ID | --day | --all`, which writes an `override` file next to the ledger. It counts from the next request on, and status.json shows it at once. A session approval never lifts the day limit; a day approval is tied to its date; `--all` is permanent. An approval lifts the limit completely, so the provider-side cap is then the only one left. Spend under an override is still recorded.

**Status file:** `status/status.json`, alone in its directory (mount the directory). `day_spent` and `sessions[id].spent` are settled spend plus what dead launchers left; what running requests hold is in `day_reserved` and `reserved`, so the numbers don't jump. Levels: `ok`, `warn` from 80% (also when over an approved limit), `blocked` at 100%. Between requests the bridge rewrites the file within a second of an approval or of midnight; nothing in the launcher has to call anything.

**What it costs in practice** (default $0.50 session limit, Large v2):
- A body never seen before is admitted up to about 240 KB with nothing spent, and about 180 KB with $0.30 left. A conversation that grew step by step gets about four times as far (its `worst` is at least one token per 4 bytes).
- An interrupted reply that outlasts the 30 s, or a provider that drops connections, uses up budget at `worst`, which can be $0.10 to $0.30 for a long conversation.

Tests (scratch in `.dev/ledger-test/`, git-ignored; local servers only):
- `timeout 300 python3 tests/ledger/test_ledger.py`: prices, body rewriting, usage clamping, fail-closed cases, approvals, status, ordinary use near the limits (250 KB conversation with $0.30 left, 60 KB fresh, main + title + three subagents), five processes on one day limit, the recorded probes against A1 and A3, the bridge in front of the stub.
- `timeout 400 python3 tests/ledger/test_regressions.py`: hostile traffic against `worst_provider.py`, which bills one token per byte, no caching and the full cap: 200 parallel requests, aborted and unreported replies, cut, odd and oversized answers, connection floods, changing token counts, random request sequences checked against the true bill after every step (highest seen: 1.49 x the limit), key leaks, TLS verification.
- `timeout 300 python3 tests/ledger/test_obl_e2e.py`: patched obl -> bridge -> stub (needs the built binary).

Not covered: the real API (the tokenizer bound is checked on nine recorded replies only, none of them dense or non-ASCII), Flash v2's reasoning at high effort, and whether the provider bills a request that is dropped half way.

### What the plugin does and does not cover
Reporting and attribution only; its own blocking is an early soft check and must not be relied on. `/cost` also prints the ledger status. A missing or non-finite event cost is flagged (`cost_unknown`) and degrades the meter instead of counting as 0, an event stream that ends without an error degrades the meter, and pending title and compaction spend is flushed on plugin unload. Not handled in the plugin (the ledger covers them): errors swallowed in `rootOf`, the race between the request hook and events, and tampering with `usage.jsonl` or the config from inside the sandbox.

### Plugin details

Server plugin, V2 Promise API (`export default { id: "obl.meter", setup }`), loaded from the bundle dir (`scripts/make-bundle.sh` symlinks `plugins/obl-meter`; directory plugin with `index.ts` at its root). Files: `core.ts` (totals, log I/O, limits, report text; no plugin API), `index.ts` (hooks, events, `/cost`).

### What it records
Append-only JSONL at `$XDG_DATA_HOME/obl/meter/usage.jsonl` (default `~/.local/share/obl/meter/`, override `OBL_METER_DIR`). Line types: `usage` (ts, epoch ms, local `day`, session, root session, agent, model `provider/id#variant`, source, upstream event id, tokens `input` = non-cached, `cache_read`, `cache_write`, `output`, `reasoning`, `cost`), `warn` (80% crossed, once per scope), `override`. Cost is upstream's own (profile prices x tokens), never recomputed. Totals per root session (child sessions roll up through `session.get().parentID`) and per local day are rebuilt from the log at start, so they survive restarts. Duplicates are dropped by event id.
- Steps: `session.step.ended` / `session.step.failed`. Agent and model come from the latest `model.request` hook call of that session and kind (events carry neither).
- Title / compaction / generate: `session.usage.recorded` is declared upstream but was NOT delivered to plugins in the tested build (only `session.usage.updated`, the running session totals, is). So the plugin remembers the latest totals and, after 250 ms without a newer one, books the part no step event accounted for as `title` (or `compaction`/`generate`/`other`, by the latest non-primary request kind). Ordering between the two event types is not guaranteed, hence the delay.

### Limits (plugin: early soft check only; the ledger above enforces)
Order, first hit wins per field: env `OBL_LIMIT_SESSION` / `OBL_LIMIT_DAY`, plugin options `limits`, `_obl.limits` of the project config, `$OPENCODE_CONFIG_DIR`, `$XDG_CONFIG_HOME/obl`, then built-in 0.50 / 1.00 (a cap always applies). JSONC is parsed best effort.
- 80%: a `warn` line in the log, a stderr line, and a warning in `/cost`. No toast: a server plugin has no UI channel (the model-visible `session.synthetic` was rejected on purpose, it costs tokens). To show a toast, a TUI plugin (`@opencode/plugin/tui`, `ctx.toast`) must read the log or the totals. Not built.
- 100% (>= limit, either scope): the `model.request` hook throws. Tested: the engine turns it into a session error with the plugin's message and no request is sent, including title requests. Only the step that crosses the limit can overshoot. The message says how to continue: `/cost override` (this root session, persisted in the log), `OBL_SPEND_OVERRIDE=1` (whole process; in service mode the service's env), or raising the limit via env/config. The day limit counts all sessions, so `/cost override` is per session and also lifts the day check for it.
- Fail safe: if the log cannot be read, created or written, or the event stream fails, the meter is "degraded" and every request is blocked (message says why) unless overridden. A corrupt line in the log is skipped, not fatal.

### /cost
`/cost` shows session and today spend vs limits (with the source of each limit), token totals, cache hit rate (cache read / (uncached + read + write) input), spend per role and per model for the session and for today. `/cost override` sets the override. Commands only have a text channel through a thrown error (no model call is made), so the report is delivered as the error message of the command (HTTP 500 `CommandExecutionError` with the text in `message` when called through the API); how the TUI renders it was not seen.

### Tests
Plugin tests: `timeout 580 tests/meter/run.sh` (needs the patched binary; scratch in `.dev/meter-test/`; stub on a free port, separate config/data per case, `obl run --standalone --auto --format json`, `/cost` through `obl serve` + HTTP). Covers: log entries and cost arithmetic against the stub prices, step cost equals obl's reported `step_finish` cost, root/agent/model/day fields, title row from the long-lived server, tiny session limit blocks the next request (stub request count unchanged), another session not blocked, `OBL_SPEND_OVERRIDE` and raised env limit allow it, daily limit blocks a new session after a process restart, blocking in the middle of one run (tool scenario: step 2 never reaches the stub), fail-safe with an unusable log dir, `/cost` output and `/cost override`.

### Plugin gaps and untested paths
- A title (or other non-step) request whose usage event comes within 250 ms of the process exiting is not booked (`obl run` can exit first; the long-lived server books it). The spend is real but missing from the log. A server-side key limit remains the backstop.
- `session.usage.recorded` handling is subscribed but unexercised (never delivered); compaction and `generate` booking, the 80% warn for the day scope, and a subagent (child session) roll-up were not run against the stub.
- Effect of `/cost override` on a blocked session was not exercised end to end (the command was; the bypass shares the code path with the env override, which was).
- TUI rendering of `/cost` output and the missing 80% toast (see above).
- Reading `_obl.limits` from the project directory relies on `ctx.location.directory`; the tests use `$OPENCODE_CONFIG_DIR`.
