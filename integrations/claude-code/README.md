# Claude Code

```sh
sufox setup claude                    # user scope: every project
sufox setup claude --scope project    # this project only (.mcp.json)
sufox setup claude --print            # show the command, change nothing
```

This runs `claude mcp add --scope <scope> --transport stdio sufox -- <path to sufox> mcp`. Check with
`claude mcp list`; inside a session, `/mcp` shows the `sufox` server and its tools.

Add to `CLAUDE.md` (the same text `sufox setup claude` prints):

```markdown
## Privileged commands on servers: use Sufox

- Use the `sufox` MCP tools (`list_hosts`, `exec`, `sudo_exec`, `sudo_batch`, `write_file`, `request_status`) for anything on a registered server that needs sudo. The owner approves each request in the Sufox desktop app.
- Never ask for, read, store or type a sudo password, and never run `sudo -S`, `ssh host sudo ...` or similar directly.
- One command per request, with its arguments as a list. No shell command lines (`sh -c`, pipes, `&&`). To change a file use `write_file`.
- If a request is denied, stop and ask the user. Do not rephrase it or try another route.
- If the result is `unknown`, check the state on the server before running anything again.
```

## How it behaves

- A tool call waits up to 45 seconds for your decision, then returns `pending_approval` with a request id.
  Claude continues with `request_status`. Nothing is lost if a call times out or is interrupted.
- In the Sufox window the request shows as **Claude Code · observed**: the operating system reports that a
  Claude Code process started the MCP server. That is information, not proof.
- Permissions you grant ("allow this exact command for 15 minutes") belong to that Claude Code session and
  end with it.
- If Claude Code runs in a sandbox that blocks Unix sockets outside the workspace, the tools return
  `BROKER_UNAVAILABLE`. Allow the Sufox socket directory (`$XDG_RUNTIME_DIR/sufox`) or run the tools
  outside the sandbox.

Sufox does not stop an agent with its own shell from running `ssh` or `sudo` directly. What it guarantees
is that the password is not there to be used. Keep sudo passwords out of files, environment variables and
chat.

Verified with Claude Code 2.1.346: `bun tests/manual/agent-flow.ts claude` runs a real non-interactive
session that lists hosts and runs `sudo id -u` on a test container through these tools.

Remove: `claude mcp remove sufox`.
