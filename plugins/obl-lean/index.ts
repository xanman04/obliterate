// obl-lean: input savers only (output is never shortened or restyled). Server plugin, V2 Promise API.
// Every saver is a switch in the plugin options / `_obl.lean` (see docs/memory-and-savers.md).
import fs from "node:fs"
import path from "node:path"
import {
  byteLen,
  collapseCarriageReturns,
  collapseProgressLines,
  collapseRepeats,
  dataDir,
  headTail,
  loadOptions,
  logSaving,
  stateDir,
  stripAnsi,
} from "./core"

const TEXT_TYPE = "text"

export default {
  id: "obl.lean",
  setup: async (ctx: any) => {
    const env = process.env
    const opts = loadOptions(env, ctx.options)
    const savingsFile = path.join(stateDir(env), "savings.jsonl")
    const outDir = path.join(dataDir(env), "tool-output")
    const log = (s: Parameters<typeof logSaving>[1]) => {
      if (opts.log && s.before !== s.after) logSaving(savingsFile, s)
    }

    // ---- root session id (the upstream root: subagents share their parent's cache namespace)
    const rootCache = new Map<string, string>()
    const rootOf = async (sessionID: string): Promise<string> => {
      const hit = rootCache.get(sessionID)
      if (hit) return hit
      let cur = sessionID
      try {
        for (let i = 0; i < 16; i++) {
          const s = await ctx.session.get({ sessionID: cur })
          if (!s?.parentID) break
          cur = s.parentID
        }
      } catch {
        // unknown parent: the session counts as its own root
      }
      rootCache.set(sessionID, cur)
      return cur
    }

    // ---- cache hint header (value = root session id). Name and providers come from the provider profile via config.
    if (opts.session_header) {
      const name = opts.session_header
      const providers = new Set(opts.session_header_providers)
      await ctx.session.hook("model.request", async (e: any) => {
        if (providers.size > 0 && !providers.has(String(e.model?.providerID))) return
        e.headers[name] = await rootOf(String(e.sessionID))
      })
    }

    // ---- compact_base: mechanical removals only (identity block, worktree hint, built-in skills 'opencode' and 'report')
    if (opts.compact_base) {
      const drop = (t: string) => t.startsWith("# Your Model\n") || t.startsWith("When you create a worktree outside the current working directory")
      const hook = async (e: any) => {
        const before = e.system.reduce((n: number, p: any) => n + byteLen(p.text), 0)
        for (let i = e.system.length - 1; i >= 0; i--) if (drop(e.system[i].text)) e.system.splice(i, 1)
        const after = e.system.reduce((n: number, p: any) => n + byteLen(p.text), 0)
        log({ saver: "compact_base", session: String(e.sessionID), tool: String(e.agent), before, after })
      }
      await ctx.session.hook("context", hook)
      await ctx.skill.transform((ed: any) => {
        for (const id of ["opencode", "report"]) ed.remove(id)
      })
    }

    // ---- tool output
    const t = opts.tool_output
    const clean = new Set(t.clean_tools)
    const skip = new Set(t.trim_skip_tools)
    try {
      // retention: files this plugin wrote, older than 7 days
      for (const f of fs.readdirSync(outDir)) {
        const p = path.join(outDir, f)
        if (/^[\w.-]+\.txt$/.test(f) && Date.now() - fs.lstatSync(p).mtimeMs > 7 * 864e5) fs.unlinkSync(p)
      }
    } catch {}

    const saveFull = (sessionID: string, callID: string, text: string): string | undefined => {
      try {
        fs.mkdirSync(outDir, { recursive: true, mode: 0o700 })
        const file = path.join(outDir, `${sessionID}-${callID}.txt`.replace(/[^\w.-]/g, "_"))
        fs.writeFileSync(file, text, { mode: 0o600 })
        return file
      } catch {
        return undefined
      }
    }

    await ctx.tool.hook("execute.after", async (e: any) => {
      if (e.status !== "completed" || e.codemode === true) return // inside Code Mode a program consumes the result
      const r = e.result
      const content: any[] = Array.isArray(r.content) ? r.content : typeof r.content === "string" ? [{ type: TEXT_TYPE, text: r.content }] : []
      const texts = content.filter((c) => c?.type === TEXT_TYPE && typeof c.text === "string")
      if (texts.length === 0) return
      const original = texts.map((c) => c.text).join("\n")
      let text = original
      const session = String(e.sessionID)
      const step = (saver: string, fn: (s: string) => string) => {
        const next = fn(text)
        if (next !== text) log({ saver, session, tool: e.tool, before: byteLen(text), after: byteLen(next) })
        text = next
      }
      if (clean.has(e.tool)) {
        if (t.ansi) step("ansi", stripAnsi)
        if (t.progress) {
          step("progress", (s) => collapseProgressLines(collapseCarriageReturns(s)).text)
        }
        if (t.repeats) step("repeats", (s) => collapseRepeats(s).text)
      }
      if (t.head_tail && !skip.has(e.tool)) {
        const known: string | undefined = r.output?.fullOutputPath ?? r.metadata?.outputPath
        let savedAt: string | undefined = typeof known === "string" ? known : undefined
        let failed = false
        const tr = headTail(text, t, (info) => {
          // The full text is saved first; without a saved copy nothing is trimmed (see below).
          savedAt ??= saveFull(session, String(e.id), original)
          if (!savedAt) {
            failed = true
            return ""
          }
          const kept = info.kept.length ? `\nError-like lines from the omitted part:\n${info.kept.join("\n")}` : ""
          return (
            `[... ${info.omittedLines} lines (${info.omittedBytes} bytes) omitted from the middle by obl-lean. ` +
            `The full output is in ${savedAt}; read it with the read tool (offset/limit) or grep it.${kept}\n]`
          )
        })
        if (tr && !failed) {
          log({ saver: "head_tail", session, tool: e.tool, before: byteLen(text), after: byteLen(tr.text) })
          text = tr.text
        }
      }
      if (text === original) return
      // One text part with the new text; non-text parts (files, images) keep their order after it.
      const rest = content.filter((c) => c?.type !== TEXT_TYPE)
      r.content = [{ type: TEXT_TYPE, text }, ...rest]
      if (r.output && typeof r.output === "object" && typeof r.output.output === "string" && r.output.output === original)
        r.output = { ...r.output, output: text }
    })
  },
}
