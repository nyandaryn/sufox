# Codex

```sh
sufox setup codex            # runs: codex mcp add sufox -- <path to sufox> mcp
sufox setup codex --print    # show the command, change nothing
```

This adds to `~/.codex/config.toml`:

```toml
[mcp_servers.sufox]
command = "/usr/local/bin/sufox"
args = ["mcp"]
```

Codex limits how long an MCP tool call may take (`tool_timeout_sec` under `[mcp_servers.sufox]`; 300
seconds in the current Codex source). A Sufox tool call waits 45 seconds for your decision by default,
110 at most, and then returns `pending_approval` with a request id, so it stays inside that limit; Codex
continues with `request_status`.

Add to `AGENTS.md` the block that `sufox setup codex` prints (the same rules as for Claude Code: use the
`sufox` tools for anything that needs sudo, never handle a password, one command per request, stop when
denied, check the server when a result is `unknown`).

In the Sufox window a request from Codex shows as **Codex · observed** when the operating system reports
a Codex process above the MCP server.

## Codex's own question before each tool call

Codex asks "allow this MCP tool?" before a tool call. With Sufox that is a second question about the same
thing: the decision that matters is made in the Sufox window. To skip Codex's question for this server
only:

```toml
[mcp_servers.sufox]
command = "/usr/local/bin/sufox"
args = ["mcp"]
default_tools_approval_mode = "approve"
```

Non-interactive runs (`codex exec`) cannot ask, so without this setting every Sufox tool call is refused
there with "MCP tool call requires approval, but approval policy is never". `sufox setup codex` does not
add the setting; it is your choice.

## What was verified

`bun tests/manual/agent-flow.ts codex` (Codex CLI 0.172.0, 2026-12-14): a real `codex exec` session with
only the Sufox server configured listed the hosts, called `sudo_exec` for `id -u` on a test container and
received `0`. The broker showed the session as **Codex · observed** (the client names itself
`codex-mcp-client`). The password did not appear in Codex's output.

Remove: `codex mcp remove sufox`.
