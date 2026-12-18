// obl-meter: usage log, spend limits and /cost. Server plugin, V2 Promise API (see docs/meter-and-roles.md).
import fs from "node:fs"
import path from "node:path"
import {
  Totals,
  appendLine,
  blockMessage,
  localDay,
  loadLimits,
  meterDir,
  ledgerSession,
  readLedgerStatus,
  readLog,
  report,
  tokensFrom,
  zeroTokens,
  type Tokens,
  WARN_AT,
  type Line,
  type Usage,
} from "./core"

// session.usage.recorded (title, compaction, generate) is declared by upstream but was not delivered to plugins in
// the tested build; session.usage.updated (running totals of a session) is, so unaccounted spend is derived from it.
const TYPES = ["session.step.ended", "session.step.failed", "session.usage.recorded", "session.usage.updated"] as const

export default {
  id: "obl.meter",
  setup: async (ctx: any) => {
    const env = process.env
    const dir = meterDir(env)
    const logFile = path.join(dir, "usage.jsonl")
    const { limits, from } = loadLimits({ env, options: ctx.options, projectDir: ctx.location?.directory })
    const ledgerStatus = env.OBL_LEDGER_STATUS // set by the launcher; the ledger there is the real enforcement point
    const envOverride = env.OBL_SPEND_OVERRIDE === "1"
    const totals = new Totals()

    // Fail safe: if the log cannot be read or written, the meter is "degraded" and blocks model requests
    // (unless overridden) instead of allowing unmetered spend.
    let degraded: string | undefined
    try {
      for (const l of readLog(logFile).lines) totals.apply(l)
      fs.mkdirSync(dir, { recursive: true })
      fs.accessSync(dir, fs.constants.W_OK)
    } catch (e: any) {
      degraded = `cannot use the usage log ${logFile}: ${e?.message ?? e}`
    }
    const write = (l: Line) => {
      try {
        appendLine(logFile, l)
      } catch (e: any) {
        degraded = `cannot write the usage log ${logFile}: ${e?.message ?? e}`
      }
      totals.apply(l) // always count it in memory
    }

    // Per session: upstream's running totals when this process first saw it, and what we recorded since.
    const base = new Map<string, { cost: number; tokens: Tokens; rec: number; recTokens: Tokens }>()
    const rootCache = new Map<string, string>()
    const rootOf = async (sessionID: string): Promise<string> => {
      const hit = rootCache.get(sessionID)
      if (hit) return hit
      let cur = sessionID
      try {
        for (let i = 0; i < 16; i++) {
          const s = await ctx.session.get({ sessionID: cur })
          if (i === 0 && !base.has(sessionID))
            base.set(sessionID, { cost: Number(s?.cost) || 0, tokens: tokensFrom(s?.tokens), rec: 0, recTokens: zeroTokens() })
          if (!s?.parentID) break
          cur = s.parentID
        }
      } catch {
        // unknown parent: the session counts as its own root
      }
      rootCache.set(sessionID, cur)
      return cur
    }

    // Who made the latest request of each kind in a session (events do not carry agent or model).
    const lastReq = new Map<string, { agent: string; model: string; at: number }>()
    const modelStr = (m: any) => `${m?.providerID}/${m?.id}${m?.variant ? "#" + m.variant : ""}`

    const warn = (scope: "session" | "day", key: string, spent: number, limit: number) => {
      const id = `${scope}:${key}:${WARN_AT}`
      if (totals.warned.has(id)) return
      const t = Date.now()
      write({ type: "warn", v: 1, ts: new Date(t).toISOString(), t, scope, key, level: WARN_AT, spent, limit })
      console.error(`obl-meter: ${scope} spend ${spent.toFixed(4)} USD is over 80% of the ${limit} USD limit`)
    }

    const unknownCost = new Set<string>()
    const cum = new Map<string, { cost: number; tokens: any; id: string; created?: number }>()
    const timers = new Map<string, ReturnType<typeof setTimeout>>()

    // Spend upstream counted for a session that no step event accounted for: title, compaction, generate.
    const reconcile = async (sessionID: string) => {
      const c = cum.get(sessionID)
      const b = base.get(sessionID)
      if (!c || !b) return
      const delta = c.cost - b.cost - b.rec
      if (!(delta > 1e-9)) return
      const total = tokensFrom(c.tokens)
      const gap = (k: keyof Tokens) => Math.max(0, total[k] - b.tokens[k] - b.recTokens[k])
      const tokens: Tokens = { input: gap("input"), cache_read: gap("cache_read"), cache_write: gap("cache_write"), output: gap("output"), reasoning: gap("reasoning") }
      const kinds = (["title", "compaction", "generate"] as const).filter((k) => lastReq.has(`${sessionID}|${k}`))
      const source: Usage["source"] =
        kinds.sort((x, y) => lastReq.get(`${sessionID}|${y}`)!.at - lastReq.get(`${sessionID}|${x}`)!.at)[0] ?? "other"
      await emit({ sessionID, source, cost: delta, tokens, id: c.id, created: c.created })
    }

    const record = async (ev: any) => {
      const d = ev.data ?? {}
      const sessionID: string = d.sessionID
      const source: Usage["source"] =
        ev.type === "session.step.ended" ? "step" : ev.type === "session.step.failed" ? "step-failed" : d.source
      const validCost = typeof d.cost === "number" && Number.isFinite(d.cost) && d.cost >= 0
      const cost = validCost ? d.cost : 0
      const tokens = tokensFrom(d.tokens)
      if (!validCost && ev.type !== "session.usage.updated") {
        // A missing or non-finite cost is unknown spend, not zero: flag the record and degrade the meter.
        degraded = `event ${ev.type} (${ev.id}) has no valid cost`
        console.error("obl-meter:", degraded)
        unknownCost.add(ev.id)
      }
      if (ev.type === "session.usage.updated") {
        // Delivery order against step events is not guaranteed, so only remember the totals and reconcile later.
        cum.set(sessionID, { cost, tokens: d.tokens, id: ev.id, created: ev.created })
        const old = timers.get(sessionID)
        if (old) clearTimeout(old)
        const tm = setTimeout(() => void enqueue(() => reconcile(sessionID)), 250)
        ;(tm as any).unref?.()
        timers.set(sessionID, tm)
        return
      } else if (cost === 0 && !d.tokens) return
      await emit({ sessionID, source, cost, tokens, id: ev.id, created: ev.created })
    }

    const emit = async (u: { sessionID: string; source: Usage["source"]; cost: number; tokens: Tokens; id: string; created?: number }) => {
      const { sessionID, source, cost, tokens } = u
      const req = lastReq.get(`${sessionID}|${source === "step" || source === "step-failed" ? "primary" : source}`)
      const t = typeof u.created === "number" ? u.created : Date.now()
      const root = await rootOf(sessionID)
      const b = base.get(sessionID)
      if (b) {
        b.rec += cost
        for (const k of Object.keys(tokens) as Array<keyof Tokens>) b.recTokens[k] += tokens[k]
      }
      write({
        type: "usage",
        v: 1,
        ts: new Date(t).toISOString(),
        t,
        day: localDay(t),
        session: sessionID,
        root,
        agent: req?.agent ?? "unknown",
        model: req?.model ?? "unknown",
        source,
        event: u.id,
        tokens,
        cost,
        ...(unknownCost.has(u.id) ? { cost_unknown: true } : {}),
      } as Usage)
      const st = totals.status(root, localDay(t), limits, envOverride)
      if (st.session.level !== "ok") warn("session", root, st.session.spent, st.session.limit)
      if (st.day.level !== "ok") warn("day", localDay(t), st.day.spent, st.day.limit)
    }

    // Events are handled one at a time; `queue` lets the request hook wait for the ones already received.
    let queue: Promise<void> = Promise.resolve()
    const enqueue = (fn: () => Promise<void>) =>
      (queue = queue.then(fn).catch((e) => console.error("obl-meter: failed to record an event", e)))
    const abort = new AbortController()
    void (async () => {
      try {
        for await (const ev of ctx.event.subscribe({ types: [...TYPES], signal: abort.signal })) {
          void enqueue(() => record(ev))
        }
        if (!abort.signal.aborted) degraded = "event stream ended unexpectedly, usage is no longer recorded"
      } catch (e) {
        if (!abort.signal.aborted) degraded = `event stream failed: ${(e as any)?.message ?? e}`
      }
      if (degraded) console.error("obl-meter:", degraded)
    })()
    const settle = async () => {
      await new Promise((r) => setTimeout(r, 0))
      await queue
    }

    await ctx.session.hook("model.request", async (e: any) => {
      lastReq.set(`${e.sessionID}|${e.kind}`, { agent: String(e.agent), model: modelStr(e.model), at: Date.now() })
      const root = await rootOf(e.sessionID) // first call for a session also records upstream's totals as the baseline
      await settle()
      const st = totals.status(root, localDay(Date.now()), limits, envOverride)
      if (st.overridden) return
      if (degraded) {
        throw new Error(
          `obl-meter: request blocked because the meter cannot guarantee the spend limit (${degraded}). ` +
            `Fix the problem, or run with OBL_SPEND_OVERRIDE=1 to continue unmetered.`,
        )
      }
      // With a ledger status present the launcher's bridge alone decides and refuses with its own clear message.
      // Blocking here on the status file would deadlock: it is only refreshed by requests, so after an approval
      // (`obl spend approve`) or at midnight it would stay "blocked" for good.
      const ls = readLedgerStatus(ledgerStatus)
      if (!ls && (st.session.level === "blocked" || st.day.level === "blocked")) throw new Error(blockMessage(st, limits, from, logFile))
    })

    await ctx.command.transform((ed: any) => {
      ed.add({
        name: "cost",
        description: "spend vs limits, cache hit rate, spend per role and model [override]",
        // A command that throws shows its message and makes no model call; that is the only text channel for commands.
        execute: async (input: any) => {
          const root = await rootOf(input.sessionID)
          if (String(input.prompt?.text ?? "").trim().toLowerCase() === "override") {
            const t = Date.now()
            write({ type: "override", v: 1, ts: new Date(t).toISOString(), t, root })
            throw new Error(`obl-meter: override set for this session (${root}). Requests are no longer blocked by the limits.`)
          }
          await settle()
          throw new Error(
            report({ totals, root, day: localDay(Date.now()), limits, from, envOverride, healthy: degraded, logFile, ledger: readLedgerStatus(ledgerStatus), ledgerSession: ledgerSession(env, root) }),
          )
        },
      })
    })

    // Flush on unload: book any title/compaction spend still waiting on its debounce timer.
    return async () => {
      abort.abort()
      for (const tm of timers.values()) clearTimeout(tm)
      await queue
      await enqueue(async () => void (await Promise.all([...cum.keys()].map(reconcile))))
    }
  },
}
