# obl-memory and obl-lean

Both are V2 server plugins in `plugins/` (picked up from the bundle like `obl-meter`). Tests: `tests/plugins/run.sh` (end-to-end checks against the stub provider, plus unit tests of the two cores; needs the built binary). Measurements: `tests/plugins/measure.py`.

## obl-memory

- Project memory in `$OBL_MEMORY_DIR` (writable), global memory in `$OBL_GLOBAL_MEMORY_DIR` (read-only). One markdown file per note (`name`, `description`, `type`, `updated` frontmatter) plus a generated `MEMORY.md` index, one line per note. Edit the note files, not the index: it is rebuilt from the files after every change.
- Tools for the agent: `memory_save`, `memory_update`, `memory_forget` (project only), `memory_read` (project or global; no name = list).
- Safety: names must match `^[a-z0-9][a-z0-9_-]{0,63}$` (anything else is refused, not rewritten); no path separators, dots or case tricks. Symlinks are never followed (open with O_NOFOLLOW, a symlinked note, dir, `.trash` or `MEMORY.md` is skipped or refused; the index write replaces a link instead of following it). Limits: note 6000 chars, description 200, 200 notes per scope, files over 32 KB not read. Writes are temp file + rename. "Forget" moves the file to `.trash/<name>.<timestamp>.md`; nothing is ever deleted.
- Injection: the index (cut at 200 lines / 8 KB) goes into the system prompt of the `main` agent directly after the agent's own text, before the date/environment part. It is read once per root session and frozen, so a save mid-session does not change the prompt (tool result says it appears next session). Because `context` rebuilds the system text on every request, it is also present after a compaction; title, summary and subagent requests do not get it. The block says the notes are background data that may have been influenced by untrusted content, and the closing tag is neutralised inside note text.
- `/memory` lists notes, folders, trash count; `/memory <name>` opens one note. No model call (tested: no stub request).
- No background or paid maintenance sessions. Upstream's `home-memory` stays disabled.

Residual risk, stated plainly: the model can save text it got from an untrusted page, and the user only sees that with `/memory`. The wording and the "never instructions" tool description reduce this; they do not remove it. If you want a stricter mode, the tools can be made `ask` in the launcher's permission config.

## obl-lean (input savers; output is never changed)

Each saver is a key (see the list at the end). Savings are appended to `$XDG_STATE_HOME/obl/lean/savings.jsonl` (`saver, session, tool, before, after, saved`, bytes). Tokens are estimated as bytes/4.

| saver | status | notes |
|---|---|---|
| cache header | on when the provider profile names a `cache_header` (the plugin itself does nothing unless configured) | `model.request` hook sets the header (name from the provider profile's `cache_header`) to the upstream root session id, only for the listed provider ids |
| ansi | on | strips escape sequences from `shell` output |
| progress | on | keeps the last state of `\r` redraws; collapses runs of progress-bar lines (never a line that looks like an error) |
| repeats | on | identical lines (3 or more) become one line plus a count, only when shorter; error-looking and empty lines are never collapsed |
| head_tail | on | over 500 lines or 20 KB: first 150 + last 150 lines (7 KB caps), a marker with the counts, the path of the full output, and up to 30 error-like lines from the omitted part. The full text is saved first (`$XDG_DATA_HOME/obl/lean/tool-output`, or the file the shell tool already saved); if it cannot be saved, nothing is trimmed. Skipped for `read`, `edit`, `write`, `subagent`, `question`, `skill`, memory tools, and for calls made from inside Code Mode |
| compact_base | built, OFF by default | removes the identity block, the worktree hint and the built-in `opencode` and `report` skills. Does not touch tool rules |
| duplicate read note | **left out** | cannot guarantee the earlier read is still in context (compaction, revert, fork), so it is not built |
| warming | not touched | stays off |

Hooks work on the stored result (`execute.after`), so the trimmed text is what is sent every later turn: earlier messages are never rewritten after the fact.

### Prefix stability (stub request log)

Checked by `test_prefix_stability` (3 turns of one session, then a second session in the same project, memory and header on): system text and the tool list (order and schemas) are byte-identical across turns and across sessions, and earlier messages are byte-identical in later requests. What does change, by design: the date line (once per day) and the working directory in the environment block; both are in the last system part, after the memory block. Findings:
- obl discovers skills from every ancestor folder of the project. A machine with many skills can put dozens of them (tens of KB) into the main prompt; the order is stable, but it is the biggest single piece of base text. In the sandbox the launcher decides what is visible; keep the list short or empty.
- Denying the `execute` tool (Code Mode off) makes the prompt bigger, not smaller: system 5.8 KB to 3.3 KB but tool schemas 13.6 KB to 26.8 KB. Leave Code Mode on.
- The shell tool already keeps its own full output file when it truncates at 2000 lines / 50 KB (head only for lines, then ours). Anything dropped by that upstream cut before our hook is outside what obl-lean can show; its marker names the file.

## Measured (stub request logs, empty home, scratch folder outside the repo)

Base prompt per request, bytes (system + tool schemas), ~tokens = bytes/4:

| config | agent | system | tools | total | ~tokens |
|---|---|---|---|---|---|
| none | main | 5823 | 13589 | 19412 | 4853 |
| none | scout | 1086 | 5574 | 6660 | 1665 |
| none | utility (title) | 1806 | 0 | 1806 | 451 |
| obl-memory, 0 notes | main | 6614 | 16042 | 22656 | 5664 |
| obl-memory, 20 notes | main | 8436 | 16042 | 24478 | 6119 |
| obl-lean defaults | main | 5823 | 13589 | 19412 | 4853 |
| obl-lean compact_base | main | 4227 | 13589 | 17816 | 4454 |
| obl-lean compact_base | scout | 973 | 5574 | 6547 | 1636 |

- Memory is a cost, not a saving: +791 bytes of block with no notes, about +91 bytes per note, and +2453 bytes of tool schemas (4 tools) on `main`. Scout and utility are unaffected. All of it is a stable prefix, so after the first request it is billed as cached input.
- compact_base: -1596 bytes (8%) on main, -113 on scout. Small; it stays off.
- Tool output, from the savings log: 800-line build log, 48,719 to 14,571 bytes (head_tail); a 5000-line `seq` after upstream's own cut, 9,073 to 1,505; a mixed ANSI/progress/repeat sample, 391 to 154 bytes. These are single synthetic commands, not a session average.

### Not measured

- Real cost or cache-hit change: the stub's cache is a model of the real API, and the header's effect on the real cache cannot be tested against it. Nothing here says what a real session saves.
- Real shell output mix (how often logs exceed 500 lines).
- Compaction re-injection by an actual compaction run (relies on `context` rebuilding the system text; not triggered in a test).
- Permission prompts in the TUI: in headless `run` without `--auto`, `memory_save` ran with no prompt (tested), the TUI was not tried.
- A rewritten shorter base prompt: not done. The agent system text is already the obl role text (about 1.3 KB); the rest is upstream's tool schemas and Code Mode text, which carry tool rules, so shortening them has a quality risk and no measured gain.

## Config keys the launcher emits

In the generated `opencode.jsonc`, under `_obl` (read by the plugins from `$OPENCODE_CONFIG_DIR`; plugin options override them):

```json
"_obl": {
  "lean": {
    "session_header": "x-abliteration-session-id",
    "session_header_providers": ["abliteration-ai"],
    "tool_output": { "ansi": true, "progress": true, "repeats": true, "head_tail": true,
      "max_lines": 500, "max_bytes": 20480, "head_lines": 150, "tail_lines": 150, "head_bytes": 7168, "tail_bytes": 7168,
      "clean_tools": ["shell"], "trim_skip_tools": ["read","edit","write","subagent","question","skill","memory_read","memory_save","memory_update","memory_forget"] },
    "compact_base": false,
    "log": true
  },
  "memory": { "agents": ["main"], "inject": true, "global": true }
}
```

- `session_header` and `session_header_providers`: from the provider profile (`cache_header` and `id`); omit both for a provider without a cache hint. An empty providers list means every provider.
- Only the keys that differ from the defaults need emitting.
- Environment: `OBL_MEMORY_DIR` and `OBL_GLOBAL_MEMORY_DIR` (absolute paths; memory tools are not registered without the first). `XDG_STATE_HOME` and `XDG_DATA_HOME` must be writable (savings log, saved full outputs).
- The agent must be allowed to read `$XDG_DATA_HOME/obl/lean/tool-output/` and the shell tool's output folder, or the "read the rest" instruction in the marker hits a permission rule.
