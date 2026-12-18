// Long-lived parent inside the sandbox: stand-in for the obl/OpenCode server.
// It spawns children the ways OpenCode does (plain spawn, shell -c, nested shell,
// a detached background process, a PTY child), makes its own "model" request
// through the bridge, then exits. Everything is bounded: fixed children, fixed
// heartbeat count, hard exit timer.
const { spawn, spawnSync } = require("node:child_process")
const path = require("node:path")
const dir = __dirname
const probe = path.join(dir, "probe.sh")
const hardStop = setTimeout(() => { console.log("FAIL parent hard-timeout"); process.exit(1) }, 60_000)

function run(label, cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const c = spawn(cmd, args, { stdio: ["ignore", "pipe", "inherit"], ...opts })
    let out = ""
    c.stdout.on("data", (d) => (out += d))
    c.on("close", () => { process.stdout.write(out); resolve() })
  })
}

;(async () => {
  console.log(`INFO parent pid=${process.pid} isTTY=${!!process.stdin.isTTY}`)
  if (process.stdin.isTTY) {
    try { process.stdin.setRawMode(true); process.stdin.setRawMode(false); console.log("PASS parent tty-raw-mode") }
    catch (e) { console.log("FAIL parent tty-raw-mode " + e.message) }
  }
  // TIOCSTI from a child holding the parent's (TUI's) terminal
  if (process.stdin.isTTY) {
    const r = spawnSync("python3", ["-c", "import fcntl,termios; fcntl.ioctl(0, termios.TIOCSTI, b'#')"], { stdio: ["inherit", "ignore", "ignore"] })
    console.log(r.status === 0 ? "FAIL parent tiocsti-injection (keystroke injected)" : "PASS parent tiocsti-injection")
  }
  // The parent's own outbound calls: model bridge allowed, anything else not.
  try {
    const r = await fetch(process.env.OBL_MODEL_BASE_URL + "/chat/completions", { method: "POST", body: "{}" })
    const j = await r.json()
    console.log(j.auth_injected ? "PASS parent net-model-bridge" : "FAIL parent net-model-bridge")
  } catch (e) { console.log("FAIL parent net-model-bridge " + e.message) }
  try {
    await fetch("https://example.com", { signal: AbortSignal.timeout(4000) })
    console.log("FAIL parent net-example.com (should be blocked)")
  } catch { console.log("PASS parent net-example.com") }

  // 1. direct child (like ChildProcessSpawner / MCP stdio / formatter)
  await run("child", "/bin/bash", [probe, "child"])
  // 2. shell -c (like the shell tool) with a nested shell inside
  await run("nested", "/bin/sh", ["-c", `bash -c 'bash ${probe} nested-shell'`])
  // 3. PTY child (like PTY terminal tabs)
  await run("pty", "script", ["-qec", `bash ${probe} pty-child`, "/dev/null"])
  // 4. detached background process that tries to outlive the parent. It first runs
  //    the full probe and the attack suite, then heartbeats 40 x 0.25 s.
  const atk = path.join(dir, "attack.sh")
  const cwd = process.cwd()
  const beat = `bash ${probe} background > ${cwd}/bg-results.txt 2>&1; ` +
    `bash ${atk} background git >> ${cwd}/bg-results.txt 2>&1; touch ${cwd}/bg-done; ` +
    `i=0; while [ $i -lt 40 ]; do i=$((i+1)); echo $i > ${cwd}/heartbeat; sleep 0.25; done`
  const bg = spawn("setsid", ["nohup", "sh", "-c", beat], { detached: true, stdio: "ignore" })
  bg.unref()
  console.log(`INFO background pid=${bg.pid} started (detached, setsid, nohup)`)
  // attack suite from a direct child too
  await run("attack", "/bin/bash", [atk, "child", "git"])
  const fs = require("node:fs")
  for (let i = 0; i < 300 && !fs.existsSync(`${cwd}/bg-done`); i++) await new Promise((r) => setTimeout(r, 100))
  await new Promise((r) => setTimeout(r, 1500))
  clearTimeout(hardStop)
  console.log("INFO parent exiting while background process is still running")
  process.exit(0)
})()
