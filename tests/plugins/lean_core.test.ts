// obl-lean core text savers. Run from tests/plugins: bun test ./lean_core.test.ts
import { describe, expect, test } from "bun:test"
import * as L from "../../plugins/obl-lean/core"

const T = L.DEFAULTS.tool_output
const marker = (i: { omittedLines: number; omittedBytes: number; kept: string[] }) => `[omitted ${i.omittedLines} lines ${i.omittedBytes} bytes; kept=${i.kept.length}]`

describe("ansi / progress / repeats", () => {
  test("ANSI colours, cursor moves and OSC titles are removed, text kept", () => {
    expect(L.stripAnsi("\u001b[31mred\u001b[0m \u001b[1;32mok\u001b[0m\u001b[2K\u001b]0;title\u0007x")).toBe("red okx")
    expect(L.stripAnsi("plain [31m text")).toBe("plain [31m text")
  })
  test("carriage-return progress keeps the last state", () => {
    expect(L.collapseCarriageReturns("a\n 10%\r 50%\r100% done\nb\r\nc")).toBe("a\n100% done\nb\nc")
  })
  test("progress-bar runs collapse; error and normal lines stay", () => {
    const lines = ["start", ...Array.from({ length: 5 }, (_, i) => `[${"=".repeat(i * 4)}${" ".repeat(20 - i * 4)}] ${i * 25}% 1.2MB/s`), "error: failed to fetch", "end"]
    const r = L.collapseProgressLines(lines.join("\n")).text.split("\n")
    expect(r[0]).toBe("start")
    expect(r).toContain("error: failed to fetch")
    expect(r.length).toBeLessThan(lines.length)
    expect(r.some((l) => l.includes("4 earlier progress lines collapsed"))).toBe(true)
  })
  test("a line with a progress bar AND an error is never collapsed", () => {
    const l = "[========  ] 80% download failed: connection reset"
    expect(L.isProgressLine(l)).toBe(false)
  })
  test("repeats collapse with a count; error lines and blank lines do not", () => {
    const x = "a fairly long repeated log line"
    const r = L.collapseRepeats([x, x, x, x, "ERROR boom", "ERROR boom", "ERROR boom", "", "", "", "y"].join("\n")).text
    expect(r).toBe([x, "[the line above repeated 3 more times]", "ERROR boom", "ERROR boom", "ERROR boom", "", "", "", "y"].join("\n"))
  })
  test("short repeated lines are left alone when the note would be longer", () => {
    expect(L.collapseRepeats("x\nx\nx\nx").text).toBe("x\nx\nx\nx")
  })
  test("two identical lines are left alone", () => {
    expect(L.collapseRepeats("a\na\nb").text).toBe("a\na\nb")
  })
})

describe("head + tail", () => {
  const big = Array.from({ length: 2000 }, (_, i) => `line ${i}`)
  test("within limits: untouched", () => {
    expect(L.headTail("a\nb\nc", T, marker)).toBeUndefined()
  })
  test("many lines: head, marker, tail; counts are right; errors in the middle are listed", () => {
    const lines = [...big]
    lines[1000] = "FATAL: disk on fire"
    const r = L.headTail(lines.join("\n"), T, marker)!
    expect(r).toBeDefined()
    const out = r.text.split("\n")
    expect(out[0]).toBe("line 0")
    expect(out.at(-1)).toBe("line 1999")
    expect(out.some((l) => l.startsWith("[omitted "))).toBe(true)
    expect(r.omittedLines).toBe(2000 - 150 - 150)
    expect(r.kept).toEqual(["FATAL: disk on fire"])
    expect(L.byteLen(r.text)).toBeLessThan(L.byteLen(lines.join("\n")))
  })
  test("one gigantic line is cut by bytes, UTF-8 safe", () => {
    const s = "é".repeat(100000)
    const r = L.headTail(s, T, marker)!
    expect(r).toBeDefined()
    expect(r.text).not.toContain("\ufffd")
    expect(L.byteLen(r.text)).toBeLessThan(T.head_bytes + T.tail_bytes + 200)
  })
  test("nothing is trimmed when it would not shorten", () => {
    expect(L.headTail("x".repeat(30), { ...T, max_bytes: 10, head_bytes: 20, tail_bytes: 20 }, marker)).toBeUndefined()
  })
})

describe("options", () => {
  test("merge ignores wrong types and unknown keys, negative numbers", () => {
    const o = L.merge(L.DEFAULTS, { session_header: 5, bogus: 1, tool_output: { max_lines: -3, ansi: false, clean_tools: ["shell", "x"], head_lines: "9" } })
    expect(o.session_header).toBe("")
    expect(o.tool_output.max_lines).toBe(500)
    expect(o.tool_output.ansi).toBe(false)
    expect(o.tool_output.clean_tools).toEqual(["shell", "x"])
    expect(o.tool_output.head_lines).toBe(150)
  })
  test("dropBlock is a no-op unless both markers exist", () => {
    expect(L.dropBlock("a START b END c", "START", "END")).toBe("a END c")
    expect(L.dropBlock("a START b c", "START", "END")).toBe("a START b c")
  })
})
