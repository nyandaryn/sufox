# 0002. Local channels and identity

Status: accepted, 2026-12-14.

## Context

The agent and the approval UI run on the same computer as the same user. The specification requires that
approval, credentials and settings are unreachable from the agent's API, and that client identity is not
called verified on the strength of a name.

## Decision

**Two Unix sockets** in `$XDG_RUNTIME_DIR/sufox` (`0700`), each `0600`, line-delimited JSON
(`{id, method, params}` → `{id, ok, result | error}`, events `{event, data}`), 4 MiB per line.

- `agent.sock`: a fixed list of methods (`AGENT_METHODS`). Anything else is `FORBIDDEN`. Each connection
  is bound to a **session** anchored to a process: the nearest known agent among the peer's ancestors, or
  the session leader. A session sees only its own requests, permissions and audit entries.
- `admin.sock`: everything a person may do. It accepts one peer.

**Who may use the admin socket.** The broker itself starts the desktop app with a clean environment and
writes one JSON line to its stdin: a 32-byte random token and the socket path. The first call on an admin
connection must be `admin.hello {token}`. It is accepted only if the kernel-reported peer pid (and its
start time) is the process the broker started **and** the token matches. Everything else is refused,
closed and recorded as `admin.refused` (rate-limited).

Started in any other way, `sufox-desktop` has no token. It then acts as a launcher: it asks the broker
over the agent channel to show the real instance (`ui.open`) and exits.

**Memory.** The broker and the app call `prctl(PR_SET_DUMPABLE, 0)` first thing, so same-user processes
cannot read their memory, environment or attach a debugger. The token never touches disk, argv or the
environment.

**Identity shown to the approver** has three levels: `observed` (the kernel shows a known agent binary
above the client), `self-reported` (the client said a name), `unverified`. No level is called verified.

**OS authentication.** Approvals can require `pkcheck --action-id science.sufox.approve --process
<pid,start,uid> --allow-user-interaction`. Policy: never / critical / production / always. If polkit or
the policy is missing, an approval that requires it fails.

**Development override.** `SUFOX_TRUSTED_UI=/abs/path[:…]` makes the admin socket accept peers by
executable path, without a token. It exists for tests. The broker reports itself as being in insecure
development mode, `sufox doctor` fails, and the app shows a red notice.

## Rejected

- One socket with roles: a parsing mistake would put approval one message away from the agent.
- Trusting the peer's executable path in production: a process can connect, pass the descriptor on, or
  exec the trusted binary after connecting; and anyone can run the trusted binary.
- A TCP port on localhost: reachable from sandboxes and browsers, no peer credentials.
- D-Bus: every session client can talk to every service; access control would be Sufox's own anyway.
- A password prompt in the terminal or an "approve" CLI command: that is the agent's side.

## Cost

Linux only: peer credentials and `prctl` go through `bun:ffi`; macOS and Windows need equivalents. A
same-user attacker who can replace the installed binaries or inject input under X11 is not stopped
(`docs/security.md`). The UI cannot be attached to an already running broker by hand; `sufox ui` asks the
broker to start or show it.
