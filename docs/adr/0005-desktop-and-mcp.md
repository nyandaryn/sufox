# 0005. Desktop app and agent integrations

Status: accepted, 2026-12-14.

## Decision

**People use the desktop app** (Tauri 2, React, Tailwind): requests, servers, permissions, activity,
settings. Its Rust part authenticates to the broker (ADR 0002) and exposes two commands to the page:
`admin_call(method, params)`, which forwards only names on a fixed list, and `initial_view`. The page has
no other Tauri capability: no file system, shell, HTTP, clipboard or window API; the content security
policy allows scripts and connections only from the app itself. The command shown in a dialog is rendered
by the same code the broker uses (`packages/shared/src/display.ts`): one chip per argument, control and
invisible characters spelled out.

The app lives in the tray. The broker starts it when a request needs a person and shows it for each new
request. Desktop notifications name the server, never the command.

**Agents use MCP or the CLI.** `sufox mcp` is a stdio MCP server; the CLI is the same client with exit
codes for scripts. Both talk to `agent.sock`. Tools: `list_hosts`, `get_host_info`, `exec`, `sudo_exec`,
`sudo_batch`, `batch_status`, `write_file`, `request_status`, `cancel_request`, `list_permissions`.

Tool calls wait a bounded time (45 s by default, 110 s at most) and return `pending_approval` with the
request id when the person has not decided; the agent polls `request_status`. Errors are stable codes with
a hint an agent can act on ("ask the owner to …"), never a suggestion to work around Sufox.

Commands are an argv array, never a shell line. Shells, interpreters, launchers and interactive programs
are refused unless the owner allows them for a host.

`sufox setup claude|codex|cursor` registers the MCP server with the agent's own tooling; `--print` shows
the change without making it.

## Rejected

- Approval in the terminal, in the agent's chat, or through an MCP elicitation: all of those are rendered
  by the agent's side.
- A web page on localhost as the UI: reachable by any local program and by browsers.
- Electron: larger, and its Node integration is one flag away from the page.
- A tool that takes a shell string: quoting would be the agent's, and the dialog could not show arguments
  exactly.
- Long-held tool calls until approval: agents' tool timeouts differ and a cancelled call would look like a
  lost request.

## Cost

No approval without a graphical session. The WebKit web process handles what is typed in the window.
