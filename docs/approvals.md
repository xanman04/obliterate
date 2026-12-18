# Approvals

The agent runs in a sandbox with no network. When a task really needs more, it can ask you. You answer in a second terminal with `obl approve`. The sandbox cannot answer for you and cannot draw on that terminal.

Code: `prototypes/sandbox/approval/` (`escalation-broker.py`, `approval-service.py`, `obl-approve`, `enter.py`, `approval_common.py`, `approval_client.py`, and the in-sandbox client `obl-escalate`), wired together by `launcher/broker.py` and `launcher/session.py`. The sandbox itself is described in `docs/sandbox-design.md`.

## 1. What can be approved

- **Network access for one command.** The command runs inside the session sandbox with the host's network added.
- **Writes outside the project are not supported in this version.** A request for them is refused before anyone is asked, with a message telling the agent to ask you to do that step yourself.
- **Git operations that need approval** (`push`, `checkout`, `reset` and so on) are not run yet, even if you would approve them. The git broker answers that they need approval and nothing runs. See `docs/git-broker.md`.

## 2. How a request reaches you

1. Inside the sandbox the agent runs `obl-escalate --net --reason "why" -- COMMAND ARGS`. The client sends one JSON line to `/run/obl/broker.sock`.
2. The broker (outside the sandbox, `launcher/broker.py`) checks that the caller is a process of this session's sandbox. It fails closed if `kernel.yama.ptrace_scope` is below 1.
3. The request becomes an immutable snapshot: the argument list exactly as given, the working directory (resolved below the project through directory descriptors, no symlinks, no `..`, and recorded with its device and inode), the capability (`network`) and the agent's reason. Unknown fields, other capabilities and malformed values are refused.
4. The snapshot goes to the approval service over a socket in a private directory (mode 0700) that is not mounted in the sandbox. The service only accepts same-user processes on the host, never a process of the sandbox.
5. The service queues it and shows it in the pane. The broker waits for the decision.

Run the pane in a second terminal, outside the sandbox:

```
obl approve [session-id | project folder]
```

With one running session it needs no argument. With several it lists them and asks you to pick. Only one pane can be attached to a session. If nobody is attached, requests wait until they time out and are then denied.

## 3. What you see

The pane shows one request at a time:

- the session and how many more are waiting;
- the command, one argument per line, shell-quoted, with the number of arguments;
- the directory, with its device and inode, which are re-checked just before the command runs;
- the permission asked for (NETWORK) and what it means;
- the agent's reason, marked as untrusted text written by the agent;
- what happens if you allow it, and how many seconds remain.

All text that comes from the agent is escaped, quoted and truncated with a marked note, so it cannot start a line or send terminal escape sequences. Non-ASCII characters in the command or path are flagged, mixed alphabets (a Cyrillic letter in `curl`) with a stronger warning, and shown as code points. If an argument is long, the pane says so and points to a file with the full request.

Keys:

- `y` allow once: this request.
- `s` allow for this obl session: the same argument list, in the same directory, with the same permission, runs again without asking until obl exits. It matches exactly; there is no prefix or pattern matching.
- `n` deny.

No answer before the timeout counts as deny. Input is flushed before each request is drawn and keys are ignored for half a second afterwards, in the pane and in the service, so a key pressed for one request cannot answer the next one.

## 4. How the approved command runs

`enter.py` runs exactly the approved snapshot inside the running session sandbox, the way `flatpak enter` or `nsenter` joins a container:

- It joins the sandbox's mount, PID, IPC, UTS and cgroup namespaces (and its user namespace), so the command sees the same filesystem as the agent: the same masked secret files, the same read-only control entries, the same watcher, the same private `/tmp`, and only the project writable. The host's SysV shared memory and message queues are out of reach. It keeps only the host's network namespace. That is the one thing approved.
- It enters only the sandbox the request came from. The sandbox's process id and start time, recorded when the request arrived, must still match, and the process must be PID 1 of its own PID namespace. A reused pid is refused.
- The command is a member of the sandbox's PID namespace, so the kernel kills it when the sandbox ends.
- It has no capabilities (all five sets are checked), `no_new_privs`, the same user id as you, its own session, no terminal, `/dev/null` as stdin, and a fixed environment (the same allowlist as the sandbox, without the model URL and shim directory, `TERM=dumb`).
- The working directory is opened again after entering, without following symlinks. If it is not the approved device and inode, nothing runs.
- If `kernel.yama.ptrace_scope` is 0, nothing runs: the agent could attach to the command.

When it ends, its output goes back to the agent, limited to the last 256 KiB, followed by a verdict line. A helper process then kills the command's session and every process left in the sandbox's PID namespace that still has the host's network, so nothing keeps the network after the command.

## 5. Timeouts and limits

- A request waits 120 seconds for your answer, then it is denied.
- An approved command is killed after 600 seconds.
- One approved command runs at a time.
- At most 8 requests wait. New prompts are rate limited. An identical request that is already waiting is refused at once. The pane shows a summary of what was refused without asking you.
- Logs are kept in `~/.local/state/obl/logs/` (`<project>.approval.log`, `<project>.broker.log`) and are size-capped.
- When the session ends, waiting requests are denied and the approval service stops. An approved command ends at the latest with the session.

## 6. Notice command

The pane only helps if you look at it. An optional command in `~/.config/obl/config.toml` can tell you when a request waits:

```toml
[approvals]
notify = ["/usr/bin/notify-send", "obl: approval waiting"]
notify_resolved = ["/usr/bin/true"]
```

Each is a list: the first item is an absolute path, the rest are fixed arguments. There is no shell and no placeholder. The text reaches the program in its environment: `OBL_NOTIFY_EVENT` (`waiting` or `resolved`), `OBL_NOTIFY_TITLE` and `OBL_NOTIFY_DETAILS`. It names the kind of permission, the program's base name and the number of arguments, and nothing else from the request. `notify` runs at most once per 30 seconds and only one notice is open at a time. `notify_resolved` runs once nothing is waiting any more. A notice is only information; you still answer in the pane. The agent's interface also shows how many approvals are waiting.

## 7. Limits

- Network access is for the whole command and everything it starts, for example scripts and install hooks of a package manager. It is not limited to the address you expected.
- An approved command can reach services on your computer: localhost ports and abstract unix sockets, because it uses the host's network namespace. Everything the agent can see inside the sandbox is there too, including obl's model bridge socket.
- It can read any file in the project (masked secret files read as empty) and send it anywhere.
- It can run project scripts. What a script does is decided at run time, not when you approved it, so a script can have changed in between. `s` covers the same command line for the whole session, whatever the script does by then.
- The agent runs as the same user in the same PID namespace and can kill an approved command, so it can make it fail. It cannot attach to it (that is why `ptrace_scope` must be 1 or higher).
- The output of an approved command comes back to the agent through a pipe that the agent can open itself through `/proc`, so the output shown to it can be mixed with text the agent wrote. It is not a reliable record of what the command printed. (A socket instead of a pipe would stop that, but then commands that open `/dev/stdout` would fail.)
- The prompt shows what the command line says. It cannot show what a program will do.
- Approval of writes outside the project, and of git operations that need approval, does not exist yet.

Tests: `timeout 600 bash prototypes/sandbox/approval/run-approval-tests.sh` (uses a listener on 127.0.0.1 and no real API).
