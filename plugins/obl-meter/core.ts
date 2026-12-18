// obl-meter core: pure logic and file I/O, no dependency on the plugin API (so it can be unit-tested and reused
// by report.ts). Everything that touches OpenCode lives in index.ts.
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

export interface Tokens {
  input: number // non-cached input, as upstream reports it
  cache_read: number
  cache_write: number
  output: number // visible output, excluding reasoning
  reasoning: number
}

export interface Usage {
  type: "usage"
  v: 1
  ts: string // ISO time of the upstream event
  t: number // same, epoch ms
  day: string // local calendar day (YYYY-MM-DD) of ts
  session: string
  root: string
  agent: string
  model: string // providerID/modelID[#variant]
  source: "step" | "step-failed" | "title" | "compaction" | "generate" | "other"
  event?: string // upstream event id, used to drop duplicates
  tokens: Tokens
  cost: number // USD, as computed by upstream from the configured prices
}

export interface Override {
  type: "override"
  v: 1
  ts: string
  t: number
  root: string
}

export interface Warn {
  type: "warn"
  v: 1
  ts: string
  t: number
  scope: "session" | "day"
  key: string // root session id or day
  level: number // 0.8
  spent: number
  limit: number
}

export type Line = Usage | Override | Warn

export interface Limits {
  session: number
  day: number
}

// Used only when no limit can be found anywhere, so the meter never runs without a cap. Same numbers as providers/*.toml.
export const DEFAULT_LIMITS: Limits = { session: 0.5, day: 1.0 }
export const WARN_AT = 0.8

export const zeroTokens = (): Tokens => ({ input: 0, cache_read: 0, cache_write: 0, output: 0, reasoning: 0 })

const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0)

/** Upstream TokenUsageInfo -> our flat shape. */
export function tokensFrom(t: any): Tokens {
  return {
    input: num(t?.input),
    cache_read: num(t?.cache?.read),
    cache_write: num(t?.cache?.write),
    output: num(t?.output),
    reasoning: num(t?.reasoning),
  }
}

export const totalInput = (t: Tokens) => t.input + t.cache_read + t.cache_write
/** Cache hit rate: cache read tokens / all input tokens (non-cached + cache read + cache write). */
export const hitRate = (t: Tokens) => (totalInput(t) > 0 ? t.cache_read / totalInput(t) : 0)

export function localDay(ms: number): string {
  const d = new Date(ms)
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

/** obl's data directory: $XDG_DATA_HOME/obl (default ~/.local/share/obl), same rule as upstream's global paths. */
export function dataDir(env: NodeJS.ProcessEnv = process.env): string {
  const base = env.XDG_DATA_HOME || path.join(env.OPENCODE_TEST_HOME ?? os.homedir(), ".local", "share")
  return path.join(base, "obl")
}

/** Directory of the meter files. OBL_METER_DIR overrides it (tests, or a shared location). */
export function meterDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.OBL_METER_DIR || path.join(dataDir(env), "meter")
}

// ---------------------------------------------------------------- aggregation

export class Agg {
  cost = 0
  tokens = zeroTokens()
  byRole = new Map<string, { cost: number; tokens: Tokens }>()
  byModel = new Map<string, { cost: number; tokens: Tokens }>()

  add(u: Usage) {
    this.cost += u.cost
    addTokens(this.tokens, u.tokens)
    for (const [map, key] of [
      [this.byRole, u.agent],
      [this.byModel, u.model],
    ] as const) {
      const cur = map.get(key) ?? { cost: 0, tokens: zeroTokens() }
      cur.cost += u.cost
      addTokens(cur.tokens, u.tokens)
      map.set(key, cur)
    }
  }
}

function addTokens(a: Tokens, b: Tokens) {
  a.input += b.input
  a.cache_read += b.cache_read
  a.cache_write += b.cache_write
  a.output += b.output
  a.reasoning += b.reasoning
}

export type Level = "ok" | "warn" | "blocked"

export interface ScopeStatus {
  spent: number
  limit: number
  ratio: number
  level: Level
}

export interface Status {
  session: ScopeStatus
  day: ScopeStatus
  overridden: boolean
}

const scope = (spent: number, limit: number): ScopeStatus => {
  const ratio = limit > 0 ? spent / limit : Infinity
  // Small epsilon: sums of floats like 0.1+0.2 must not slip under a limit that is exactly reached.
  const level: Level = ratio >= 1 - 1e-9 ? "blocked" : ratio >= WARN_AT - 1e-9 ? "warn" : "ok"
  return { spent, limit, ratio, level }
}

/** Running totals per root session and per local day, rebuilt from the log at start and updated live. */
export class Totals {
  roots = new Map<string, Agg>()
  days = new Map<string, Agg>()
  overrides = new Set<string>()
  warned = new Set<string>() // `${scope}:${key}:${level}`
  seen = new Set<string>() // upstream event ids already counted

  apply(line: Line): boolean {
    if (line.type === "override") {
      this.overrides.add(line.root)
      return true
    }
    if (line.type === "warn") {
      this.warned.add(`${line.scope}:${line.key}:${line.level}`)
      return true
    }
    if (line.event) {
      if (this.seen.has(line.event)) return false
      this.seen.add(line.event)
    }
    for (const [map, key] of [
      [this.roots, line.root],
      [this.days, line.day],
    ] as const) {
      const agg = map.get(key) ?? new Agg()
      agg.add(line)
      map.set(key, agg)
    }
    return true
  }

  root(root: string) {
    return this.roots.get(root) ?? new Agg()
  }
  day(day: string) {
    return this.days.get(day) ?? new Agg()
  }

  status(root: string, day: string, limits: Limits, envOverride: boolean): Status {
    return {
      session: scope(this.root(root).cost, limits.session),
      day: scope(this.day(day).cost, limits.day),
      overridden: envOverride || this.overrides.has(root),
    }
  }
}

// ---------------------------------------------------------------- the log

/** Reads usage.jsonl. Throws if the file exists but cannot be read; a missing file is an empty log. Bad lines are counted. */
export function readLog(file: string): { lines: Line[]; bad: number } {
  let text: string
  try {
    text = fs.readFileSync(file, "utf8")
  } catch (e: any) {
    if (e?.code === "ENOENT") return { lines: [], bad: 0 }
    throw e
  }
  const lines: Line[] = []
  let bad = 0
  for (const raw of text.split("\n")) {
    if (!raw.trim()) continue
    try {
      const j = JSON.parse(raw)
      if (j && (j.type === "usage" || j.type === "override" || j.type === "warn")) lines.push(j)
      else bad++
    } catch {
      bad++
    }
  }
  return { lines, bad }
}

export function appendLine(file: string, line: Line) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.appendFileSync(file, JSON.stringify(line) + "\n")
}

// ---------------------------------------------------------------- limits

function stripJsonc(text: string): string {
  // Comments and trailing commas outside strings. Best effort: gen-config writes plain JSON.
  let out = ""
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1
      out += text.slice(i, j + 1)
      i = j
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++
      out += "\n"
    } else if (c === "/" && text[i + 1] === "*") {
      i = text.indexOf("*/", i + 2)
      if (i < 0) break
      i++
    } else out += c
  }
  return out.replace(/,(\s*[}\]])/g, "$1")
}

function readJsonc(file: string): any {
  let text: string
  try {
    text = fs.readFileSync(file, "utf8")
  } catch {
    return undefined
  }
  try {
    return JSON.parse(text)
  } catch {}
  try {
    return JSON.parse(stripJsonc(text))
  } catch {
    return undefined
  }
}

const positive = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : undefined)

export interface LimitSources {
  env?: NodeJS.ProcessEnv
  options?: Record<string, any>
  projectDir?: string
}

/**
 * Effective limits, first hit per field wins:
 *   OBL_LIMIT_SESSION / OBL_LIMIT_DAY env, plugin options `limits`, `_obl.limits` of the project config,
 *   of $OPENCODE_CONFIG_DIR, of the global obl config ($XDG_CONFIG_HOME/obl), then DEFAULT_LIMITS.
 * Missing or invalid values fall back to the default (a cap always applies).
 */
export function loadLimits(src: LimitSources = {}): { limits: Limits; from: Record<keyof Limits, string> } {
  const env = src.env ?? process.env
  const cfgHome = env.XDG_CONFIG_HOME || path.join(env.OPENCODE_TEST_HOME ?? os.homedir(), ".config")
  const dirs: Array<[string, string | undefined]> = [
    ["project config", src.projectDir],
    ["OPENCODE_CONFIG_DIR", env.OPENCODE_CONFIG_DIR],
    ["global config", path.join(cfgHome, "obl")],
  ]
  const fromConfig = (field: keyof Limits): [number, string] | undefined => {
    for (const [label, dir] of dirs) {
      if (!dir) continue
      for (const name of ["opencode.jsonc", "opencode.json"]) {
        const v = positive(readJsonc(path.join(dir, name))?._obl?.limits?.[field])
        if (v !== undefined) return [v, `${label}/${name}`]
      }
    }
    return undefined
  }
  const pick = (field: keyof Limits, envName: string): [number, string] => {
    const e = positive(Number(env[envName]))
    if (e !== undefined) return [e, envName]
    const o = positive(src.options?.limits?.[field])
    if (o !== undefined) return [o, "plugin options"]
    return fromConfig(field) ?? [DEFAULT_LIMITS[field], "built-in default"]
  }
  const [session, ss] = pick("session", "OBL_LIMIT_SESSION")
  const [day, ds] = pick("day", "OBL_LIMIT_DAY")
  return { limits: { session, day }, from: { session: ss, day: ds } }
}

// ---------------------------------------------------------------- ledger status (written by launcher/ledger.py)

export interface LedgerStatus {
  updated: number
  day: string
  limits: Limits
  day_spent: number
  day_level: Level
  sessions: Record<string, { spent: number; level: Level }>
  in_flight: number
  override: boolean
  corrupt_lines: number
}

/** The ledger counts per launcher run (OBL_SESSION_ID), not per engine session. */
export const ledgerSession = (env: Record<string, string | undefined>, root: string) => env.OBL_SESSION_ID || root

/** The launcher's ledger is the authority on spend. Returns undefined if the file is absent or unreadable. */
export function readLedgerStatus(file: string | undefined): LedgerStatus | undefined {
  if (!file) return undefined
  try {
    const j = JSON.parse(fs.readFileSync(file, "utf8"))
    return typeof j?.day_spent === "number" && j.sessions ? (j as LedgerStatus) : undefined
  } catch {
    return undefined
  }
}

// ---------------------------------------------------------------- text

export const usd = (n: number) => `$${n.toFixed(n !== 0 && Math.abs(n) < 0.01 ? 6 : 4)}`
const pct = (n: number) => `${(n * 100).toFixed(1)}%`
const k = (n: number) => n.toLocaleString("en-US")

function scopeLine(label: string, s: ScopeStatus) {
  const flag = s.level === "blocked" ? "  LIMIT REACHED" : s.level === "warn" ? "  warning: over 80%" : ""
  return `${label.padEnd(8)} ${usd(s.spent)} of ${usd(s.limit)} (${pct(s.ratio)})${flag}`
}

function breakdown(title: string, map: Map<string, { cost: number; tokens: Tokens }>, total: number) {
  const rows = [...map.entries()].sort((a, b) => b[1].cost - a[1].cost)
  if (!rows.length) return [`${title}: none yet`]
  return [
    `${title}:`,
    ...rows.map(([name, v]) => `  ${name.padEnd(44)} ${usd(v.cost).padStart(10)}  ${pct(total > 0 ? v.cost / total : 0).padStart(6)}`),
  ]
}

export interface ReportInput {
  totals: Totals
  root: string
  day: string
  limits: Limits
  from: Record<keyof Limits, string>
  envOverride: boolean
  healthy: string | undefined // reason the meter is degraded, if any
  logFile: string
  ledger?: LedgerStatus
  ledgerSession?: string
}

export function report(i: ReportInput): string {
  const st = i.totals.status(i.root, i.day, i.limits, i.envOverride)
  const s = i.totals.root(i.root)
  const d = i.totals.day(i.day)
  const out: string[] = []
  out.push(scopeLine("session", st.session))
  out.push(scopeLine("today", st.day))
  out.push(`limits   session ${usd(i.limits.session)} (${i.from.session}), day ${usd(i.limits.day)} (${i.from.day})`)
  if (st.overridden) out.push("override active: requests are not blocked for this session")
  if (i.healthy) out.push(`METER DEGRADED: ${i.healthy}`)
  if (i.ledger) {
    const ls = i.ledger.sessions[i.ledgerSession ?? i.root]
    out.push(
      `ledger (authoritative, enforced by the launcher): session ${usd(ls?.spent ?? 0)} of ${usd(i.ledger.limits.session)} [${ls?.level ?? "ok"}], ` +
        `day ${usd(i.ledger.day_spent)} of ${usd(i.ledger.limits.day)} [${i.ledger.day_level}], in flight ${i.ledger.in_flight}`,
    )
  } else out.push("ledger: no status file (OBL_LEDGER_STATUS); only this plugin's own log is shown, and it does not enforce limits reliably")
  out.push("")
  for (const [label, agg] of [
    ["session", s],
    ["today", d],
  ] as const) {
    const t = agg.tokens
    out.push(
      `${label} tokens: input ${k(totalInput(t))} (cache read ${k(t.cache_read)}, cache write ${k(t.cache_write)}, uncached ${k(t.input)}), output ${k(t.output)}, reasoning ${k(t.reasoning)}`,
    )
    out.push(`${label} cache hit rate: ${pct(hitRate(t))}`)
  }
  out.push("")
  out.push(...breakdown("session spend by role", s.byRole, s.cost))
  out.push(...breakdown("session spend by model", s.byModel, s.cost))
  out.push(...breakdown("today spend by role", d.byRole, d.cost))
  out.push(...breakdown("today spend by model", d.byModel, d.cost))
  out.push("")
  out.push(`log: ${i.logFile}`)
  out.push("`/cost override` only affects this plugin's early check; the launcher ledger decides (to continue past a limit, run `obl spend approve` in another terminal).")
  return out.join("\n")
}

export function blockMessage(st: Status, limits: Limits, from: Record<keyof Limits, string>, logFile: string): string {
  const parts: string[] = []
  if (st.session.level === "blocked")
    parts.push(`session spend ${usd(st.session.spent)} reached the session limit ${usd(st.session.limit)}`)
  if (st.day.level === "blocked") parts.push(`today's spend ${usd(st.day.spent)} reached the daily limit ${usd(st.day.limit)}`)
  return [
    `obl-meter: request blocked, ${parts.join(" and ")}. No model call was made.`,
    "To continue: run /cost override (this session), start obl with OBL_SPEND_OVERRIDE=1 (this run), " +
      `or raise the limit (OBL_LIMIT_SESSION / OBL_LIMIT_DAY, or _obl.limits in the config: now session from ${from.session}, day from ${from.day}).`,
    `Usage log: ${logFile}`,
  ].join("\n")
}
