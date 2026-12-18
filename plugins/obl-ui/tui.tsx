// obl-ui: compact status area (spend vs limits, model, sandbox state) and toasts, as a TUI plugin.
// Inputs, all optional and read gently (every POLL_MS); a missing or invalid file just hides that part:
//   $OBL_LEDGER_STATUS             status.json from the ledger: day_spent, day_level, limits{session,day}, sessions{id:{spent,level}}
//   <dir of status>/update.json    {state: "installed"|"blocked", version, issues}
//   <dir of status>/approvals.json {count: N}   (a bare number or {pending: N} also works)
//   <dir of status>/notices.json   {notes: [text, ...]}  start-up notes of the sandbox, each shown once as a toast
import fs from "node:fs"
import path from "node:path"
import { createSignal, Show } from "solid-js"

const POLL_MS = 2000
const WARN_AT = 0.8

type Level = "ok" | "warn" | "blocked"
type Status = {
  day_spent: number
  day_level?: Level
  limits: { session: number; day: number }
  sessions: Record<string, { spent: number; level?: Level }>
}

function readJson(file: string | undefined): any {
  if (!file) return undefined
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"))
  } catch {
    return undefined
  }
}
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined)
const usd = (v: number) => "$" + (v >= 100 ? v.toFixed(0) : v.toFixed(2))
const worse = (a?: Level, b?: Level): Level =>
  a === "blocked" || b === "blocked" ? "blocked" : a === "warn" || b === "warn" ? "warn" : "ok"
const byRatio = (spent: number, limit: number): Level =>
  limit > 0 && spent / limit >= 1 ? "blocked" : limit > 0 && spent / limit >= WARN_AT ? "warn" : "ok"

function parseStatus(raw: any): Status | undefined {
  if (!raw || typeof raw !== "object") return undefined
  const session = num(raw.limits?.session)
  const day = num(raw.limits?.day)
  const spent = num(raw.day_spent)
  if (session === undefined || day === undefined || spent === undefined) return undefined
  const sessions = raw.sessions && typeof raw.sessions === "object" ? raw.sessions : {}
  return { day_spent: spent, day_level: raw.day_level, limits: { session, day }, sessions }
}
function approvalsCount(raw: any) {
  const v = num(raw) ?? num(raw?.count) ?? num(raw?.pending)
  return v && v > 0 ? Math.floor(v) : 0
}

export default {
  id: "obl.ui",
  setup(context: any) {
    const file = process.env.OBL_LEDGER_STATUS
    const dir = file ? path.dirname(file) : undefined
    const sessionID = process.env.OBL_SESSION_ID ?? ""

    const [status, setStatus] = createSignal<Status | undefined>(undefined)
    const [approvals, setApprovals] = createSignal(0)
    // The host replaces a visible toast with a new one, so toasts are shown one after another.
    const pending: any[] = []
    let showing = false
    const next = () => {
      const item = pending.shift()
      if (!item) {
        showing = false
        return
      }
      showing = true
      context.ui.toast.show(item)
      setTimeout(next, (item.duration ?? 5000) + 300)
    }
    const toast = (item: any) => {
      pending.push(item)
      if (!showing) next()
    }
    const seen = { warn: false, blocked: false, update: "", approvals: 0, notes: 0 }

    const sessionLevel = (s: Status): Level =>
      worse(s.sessions[sessionID]?.level, byRatio(s.sessions[sessionID]?.spent ?? 0, s.limits.session))
    const dayLevel = (s: Status): Level => worse(s.day_level, byRatio(s.day_spent, s.limits.day))

    const poll = () => {
      const s = parseStatus(readJson(file))
      setStatus(s)
      if (s) {
        const level = worse(sessionLevel(s), dayLevel(s))
        if (level === "blocked" && !seen.blocked) {
          seen.blocked = true
          toast({
            variant: "error",
            title: "Spend limit reached",
            message: "Requests are blocked. See `obl spend status`.",
            duration: 7000,
          })
        } else if (level === "warn" && !seen.warn) {
          seen.warn = true
          toast({
            variant: "warning",
            title: "80% of the spend limit",
            message: `session ${usd(s.sessions[sessionID]?.spent ?? 0)}/${usd(s.limits.session)} · day ${usd(s.day_spent)}/${usd(s.limits.day)}`,
            duration: 8000,
          })
        }
        if (level === "ok") {
          seen.warn = false
          seen.blocked = false
        }
      }
      const update = readJson(dir && path.join(dir, "update.json"))
      const key = update && (update.state === "installed" || update.state === "blocked") ? `${update.state}:${update.version ?? ""}` : ""
      if (key && key !== seen.update) {
        if (update.state === "installed")
          toast({
            variant: "success",
            title: "Update installed",
            message: `${update.version ? "v" + update.version + " · " : ""}restart to apply`,
            duration: 7000,
          })
        else
          toast({
            variant: "warning",
            title: "Update blocked",
            message: Array.isArray(update.issues) ? update.issues.slice(0, 3).join("; ") : String(update.issues ?? "see `obl doctor`"),
            duration: 7000,
          })
      }
      seen.update = key
      const n = approvalsCount(readJson(dir && path.join(dir, "approvals.json")))
      setApprovals(n)
      if (n > 0 && n !== seen.approvals)
        toast({
          variant: "warning",
          title: `${n} approval${n === 1 ? "" : "s"} waiting`,
          message: "Run `obl approve` in another terminal.",
          duration: 7000,
        })
      seen.approvals = n
      const notes = readJson(dir && path.join(dir, "notices.json"))?.notes
      if (Array.isArray(notes)) {
        for (const note of notes.slice(seen.notes))
          toast({ variant: "warning", title: "Sandbox note", message: String(note).replace(/^obl: note: /, ""), duration: 15000 })
        seen.notes = notes.length
      }
    }
    poll()
    const timer = setInterval(poll, POLL_MS)

    // Right side of the line under the input: spend against the limits. Greyscale: the level shows as a glyph and
    // as inverse video (blocked), never as a colour.
    const Strip = () => {
      const t = context.theme
      const mark = (l: Level) => (l === "blocked" ? "✗ " : l === "warn" ? "▲ " : "")
      return (
        <box flexDirection="row" gap={1} flexShrink={0} flexGrow={1} justifyContent="flex-end">
          <Show when={approvals() > 0}>
            <text fg={t.text.base} wrapMode="none" flexShrink={0}>{`${approvals()} approval${approvals() === 1 ? "" : "s"} waiting  ·`}</text>
          </Show>
          <Show when={status()} fallback={<text fg={t.text.muted} wrapMode="none">spend: no data</text>}>
            {(s) => {
              const level = () => worse(sessionLevel(s()), dayLevel(s()))
              return (
                <text
                  fg={level() === "blocked" ? "#111111" : level() === "warn" ? t.text.base : t.text.muted}
                  bg={level() === "blocked" ? t.text.base : undefined}
                  attributes={level() === "ok" ? 0 : 1}
                  wrapMode="none"
                  flexShrink={0}
                >
                  {mark(level())}
                  {`session ${usd(s().sessions[sessionID]?.spent ?? 0)} / ${usd(s().limits.session)}  ·  day ${usd(s().day_spent)} / ${usd(s().limits.day)}`}
                </text>
              )
            }}
          </Show>
        </box>
      )
    }

    const d1 = context.ui.slot({ append: "prompt.footer", render: () => <Strip /> })
    return () => {
      clearInterval(timer)
      d1()
    }
  },
}
