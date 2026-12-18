# UI previews

Rendered from a pty running the real binary against the stub provider (pyte + JetBrains Mono), so a real terminal differs a little. `.txt` files are the plain-text screens. Limits shown are the real defaults ($0.50 session / $1.00 day).

- `start-{80,120,200}`, `conversation-{80,104,120,200}`, `palette-{80,120,200}`, `model-picker-120`, `permission-120`, `question-120`, `subagent-120` (finished subagent row), `tool-output-collapsed-120` / `tool-output-expanded-120`.
- `state-warn-120`, `state-blocked-120` (toast and spend line), `state-not-sandboxed-80`, `theme-light-*` (light theme).

## Known differences from the design
- Left footer says `ctrl+p for commands`, not `? for shortcuts` (`?` is not bound). `10.1K (8%)` between the sides is upstream's context figure.
- No token count in "Working…" (no live counter to read).
- Diff: removed lines are not dimmer than added ones: upstream's diff widget draws code with syntax colours and has no colour option for removed text; fixing it needs a larger patch, skipped. Line numbers and muted text are a little brighter for WCAG 4.5:1.
- Warnings and notices are toasts at the top right, not a "warnings:" row.
- A subagent that is still running was not captured (the stub finishes it instantly).
- Agent colours from `config/roles.json` are not shown (greys only).
