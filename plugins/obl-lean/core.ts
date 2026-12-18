// obl-lean: pure helpers (options, text savers, savings log). No plugin API here, so tests can load it directly.
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

// ---------------------------------------------------------------- options

export interface Options {
  /** Header name for the provider's cache hint (value: the root session id). Empty = off. */
  session_header: string
  /** Provider ids that get the header. Empty = every provider. */
  session_header_providers: string[]
  tool_output: {
    /** Strip ANSI escape sequences. */
    ansi: boolean
    /** Keep only the last state of carriage-return progress output, and collapse runs of progress-bar lines. */
    progress: boolean
    /** Collapse runs of identical lines (error-looking lines are never collapsed). */
    repeats: boolean
    /** Trim oversized output to head + tail, with a marker and the full text saved to a file. */
    head_tail: boolean
    max_lines: number
    max_bytes: number
    head_lines: number
    tail_lines: number
    head_bytes: number
    tail_bytes: number
    /** Tools whose output gets ansi/progress/repeats cleaning. */
    clean_tools: string[]
    /** Tools never trimmed to head + tail (the model controls their size, or their output is the point). */
    trim_skip_tools: string[]
  }
  /** Mechanical removals from the base prompt: built-in skills 'opencode' and 'report', the model identity block, the worktree hint. */
  compact_base: boolean
  /** Where per-saver byte counts are logged. Empty = $XDG_STATE_HOME/obl/lean/savings.jsonl. */
  log: boolean
}

export const DEFAULTS: Options = {
  session_header: "",
  session_header_providers: [],
  tool_output: {
    ansi: true,
    progress: true,
    repeats: true,
    head_tail: true,
    max_lines: 500,
    max_bytes: 20 * 1024,
    head_lines: 150,
    tail_lines: 150,
    head_bytes: 7 * 1024,
    tail_bytes: 7 * 1024,
    clean_tools: ["shell"],
    trim_skip_tools: ["read", "edit", "write", "subagent", "question", "skill", "memory_read", "memory_save", "memory_update", "memory_forget"],
  },
  compact_base: false,
  log: true,
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v)

/** Deep merge of plain objects; arrays and scalars replace. Values of the wrong type are ignored. */
export function merge<T>(base: T, over: unknown): T {
  if (!isObj(over) || !isObj(base)) return base
  const out: any = { ...base }
  for (const [k, v] of Object.entries(over)) {
    if (!(k in (base as any))) continue
    const b = (base as any)[k]
    if (isObj(b)) out[k] = merge(b, v)
    else if (Array.isArray(b)) {
      if (Array.isArray(v) && v.every((x) => typeof x === "string")) out[k] = v
    } else if (typeof b === typeof v && (typeof v !== "number" || (Number.isFinite(v) && v >= 0))) out[k] = v
  }
  return out
}

function readJson(file: string): any {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"))
  } catch {
    return undefined
  }
}

/** Priority: plugin options, then `_obl.lean` of the generated config in $OPENCODE_CONFIG_DIR, then DEFAULTS. */
export function loadOptions(env: NodeJS.ProcessEnv, pluginOptions: unknown): Options {
  let o = DEFAULTS
  const dir = env.OPENCODE_CONFIG_DIR
  if (dir) {
    for (const name of ["opencode.jsonc", "opencode.json"]) {
      const j = readJson(path.join(dir, name))
      if (j?._obl?.lean) {
        o = merge(o, j._obl.lean)
        break
      }
    }
  }
  return merge(o, pluginOptions)
}

// ---------------------------------------------------------------- savings log

export function stateDir(env: NodeJS.ProcessEnv): string {
  const base = env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state")
  return path.join(base, "obl", "lean")
}

export function dataDir(env: NodeJS.ProcessEnv): string {
  const base = env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share")
  return path.join(base, "obl", "lean")
}

export interface Saving {
  saver: string
  session: string
  tool?: string
  /** bytes of what the model would have received without the saver */
  before: number
  /** bytes it received */
  after: number
  note?: string
}

/** Appends one JSON line. Best effort: a log failure never affects the request. */
export function logSaving(file: string, s: Saving): void {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.appendFileSync(file, JSON.stringify({ v: 1, ts: new Date().toISOString(), ...s, saved: s.before - s.after }) + "\n")
  } catch {}
}

export function readSavings(file: string): Array<Saving & { saved: number; ts: string }> {
  try {
    return fs
      .readFileSync(file, "utf8")
      .split("\n")
      .filter(Boolean)
      .flatMap((l) => {
        try {
          return [JSON.parse(l)]
        } catch {
          return []
        }
      })
  } catch {
    return []
  }
}

// ---------------------------------------------------------------- text savers

// ECMA-48: CSI (ESC [ ... final), OSC (ESC ] ... BEL or ESC \), and two-byte escapes. Pattern from ansi-regex 6.3.0
// (MIT, Copyright (c) Sindre Sorhus; full notice in NOTICE), inlined to avoid a dependency inside the sandbox bundle.
const ANSI = new RegExp(
  "[\\u001B\\u009B][[\\]()#;?]*(?:(?:(?:(?:;[-a-zA-Z\\d/#&.:=?%@~_]+)*|[a-zA-Z\\d]+(?:;[-a-zA-Z\\d/#&.:=?%@~_]*)*)?\\u0007)|(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PR-TZcf-ntqry=><~]))",
  "g",
)

export const stripAnsi = (s: string): string => (s.includes("\u001B") || s.includes("\u009B") ? s.replace(ANSI, "") : s)

/** A bare carriage return redraws the line: keep what the terminal would end up showing (the last non-empty segment). */
export function collapseCarriageReturns(s: string): string {
  if (!s.includes("\r")) return s
  return s
    .split("\n")
    .map((line) => {
      if (!line.includes("\r")) return line
      const parts = line.replace(/\r+$/, "").split("\r")
      let last = parts[parts.length - 1]
      for (let i = parts.length - 1; i >= 0 && last === ""; i--) last = parts[i]
      return last
    })
    .join("\n")
}

const BAR_CHARS = /[█▉▊▋▌▍▎▏▓▒░■□▪▫●○⣿#=]{6,}|\[[#=>\-. ]{10,}\]/
const PERCENT = /(^|\s)\d{1,3}(\.\d+)?\s?%(\s|$|\||\])/
const ERRORISH = /\b(error|errors|fail|failed|failure|fatal|panic|exception|traceback|denied|cannot|refused|warning|warn|E[A-Z]{3,}|segfault|abort(ed)?)\b/i

/** Progress-bar-looking line: a drawn bar plus a percentage, or a bar with a transfer/ETA hint. */
export const isProgressLine = (l: string): boolean =>
  l.length < 300 && BAR_CHARS.test(l) && (PERCENT.test(l) || /\b(eta|ETA|it\/s|MB\/s|kB\/s|KiB\/s|MiB\/s|\d+\/\d+)\b/.test(l)) && !ERRORISH.test(l)

/** Runs of 2 or more progress-bar lines become the last one plus a count. */
export function collapseProgressLines(s: string): { text: string; collapsed: number } {
  const lines = s.split("\n")
  const out: string[] = []
  let collapsed = 0
  for (let i = 0; i < lines.length; i++) {
    if (!isProgressLine(lines[i])) {
      out.push(lines[i])
      continue
    }
    let j = i
    while (j + 1 < lines.length && isProgressLine(lines[j + 1])) j++
    if (j > i) {
      collapsed += j - i
      out.push(`[${j - i} earlier progress lines collapsed]`, lines[j])
    } else out.push(lines[i])
    i = j
  }
  return { text: out.join("\n"), collapsed }
}

/** Runs of identical lines become the line once plus a count. Error-looking and empty lines are kept as they are. */
export function collapseRepeats(s: string, minRun = 3): { text: string; collapsed: number } {
  const lines = s.split("\n")
  const out: string[] = []
  let collapsed = 0
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]
    let j = i
    while (j + 1 < lines.length && lines[j + 1] === l) j++
    const run = j - i + 1
    const note = `[the line above repeated ${run - 1} more times]`
    // only when it is shorter than the lines it replaces
    if (run >= minRun && l.trim() !== "" && !ERRORISH.test(l) && (run - 1) * (l.length + 1) > note.length) {
      out.push(l, note)
      collapsed += run - 1
    } else for (let k = i; k <= j; k++) out.push(l)
    i = j
  }
  return { text: out.join("\n"), collapsed }
}

const enc = new TextEncoder()
export const byteLen = (s: string): number => enc.encode(s).length
export const countLines = (s: string): number => (s === "" ? 0 : s.split("\n").length - (s.endsWith("\n") ? 1 : 0))

/** Longest prefix of `s` of at most `bytes` UTF-8 bytes and `lines` lines, ending on a line break when possible. */
function headOf(s: string, lines: number, bytes: number): string {
  let end = 0
  for (let n = 0; n < lines; n++) {
    const nl = s.indexOf("\n", end)
    if (nl === -1) {
      end = s.length
      break
    }
    end = nl + 1
  }
  let h = s.slice(0, end)
  if (byteLen(h) > bytes) {
    // too many bytes: cut at the byte limit (code point safe), then back up to a line break if one is near
    const buf = new Uint8Array(bytes)
    const { read } = enc.encodeInto(h, buf)
    h = h.slice(0, read)
    const nl = h.lastIndexOf("\n")
    if (nl > h.length / 2) h = h.slice(0, nl + 1)
  }
  return h
}

function tailOf(s: string, lines: number, bytes: number): string {
  let start = s.length
  for (let n = 0; n < lines; n++) {
    const nl = s.lastIndexOf("\n", start - 2)
    if (nl === -1) {
      start = 0
      break
    }
    start = nl + 1
  }
  let t = s.slice(start)
  if (byteLen(t) > bytes) {
    // keep the last `bytes` bytes, from a code point boundary
    const b = enc.encode(t)
    let from = b.length - bytes
    while (from < b.length && (b[from] & 0xc0) === 0x80) from++
    t = new TextDecoder().decode(b.slice(from))
    const nl = t.indexOf("\n")
    if (nl !== -1 && nl < t.length / 2) t = t.slice(nl + 1)
  }
  return t
}

export interface Trimmed {
  text: string
  omittedLines: number
  omittedBytes: number
  /** error-looking lines found in the omitted part (capped), repeated in the marker */
  kept: string[]
}

/** Head + tail of `s`. Returns undefined when `s` is within the limits or trimming would not shorten it. */
export function headTail(
  s: string,
  o: Pick<Options["tool_output"], "max_lines" | "max_bytes" | "head_lines" | "tail_lines" | "head_bytes" | "tail_bytes">,
  markerFor: (info: { omittedLines: number; omittedBytes: number; kept: string[] }) => string,
): Trimmed | undefined {
  if (countLines(s) <= o.max_lines && byteLen(s) <= o.max_bytes) return undefined
  const head = headOf(s, o.head_lines, o.head_bytes)
  const tail = tailOf(s, o.tail_lines, o.tail_bytes)
  if (head.length + tail.length >= s.length) return undefined
  const middle = s.slice(head.length, s.length - tail.length)
  const omittedLines = countLines(middle)
  const omittedBytes = byteLen(middle)
  const kept: string[] = []
  for (const l of middle.split("\n")) {
    if (kept.length >= 30) break
    if (ERRORISH.test(l)) kept.push(l.length > 300 ? l.slice(0, 300) + " ..." : l)
  }
  const marker = markerFor({ omittedLines, omittedBytes, kept })
  const sep = head.endsWith("\n") ? "" : "\n"
  const text = head + sep + marker + (tail.startsWith("\n") ? "" : "\n") + tail
  if (byteLen(text) >= byteLen(s)) return undefined
  return { text, omittedLines, omittedBytes, kept }
}

// ---------------------------------------------------------------- base prompt (compact_base)

/** Removes one named block from the system text. Both markers must be present, or nothing changes. */
export function dropBlock(text: string, start: string, endBefore: string): string {
  const a = text.indexOf(start)
  if (a === -1) return text
  const b = text.indexOf(endBefore, a + start.length)
  if (b === -1) return text
  return text.slice(0, a) + text.slice(b)
}
