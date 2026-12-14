# Sufox

[Website](https://nyandaryn.github.io/sufox/) · [Install with AI](https://nyandaryn.github.io/sufox/#install) · [Agent instructions](docs/install.md)

Sufox is a local broker between your AI coding agents and `sudo` on your servers. An agent asks for one
command on one server. You see the server and the exact command in the Sufox window and approve or deny.
Sufox runs it and returns the result. The agent never gets the password, and cannot approve for itself.

```
 Claude Code / Codex / Cursor / any CLI
        │  "sudo systemctl restart nginx on web-1"         (MCP tool or `sufox sudo`)
        ▼
   Sufox broker ──▶ Sufox window: you read it, you decide
        │  approved
        ▼
   SSH to the pinned server ─▶ sudo ─▶ result back to the agent, without any secret
```

Status: version 0.1.0, **Linux x64 with a desktop session**. Not tested anywhere else. Read
[docs/security.md](docs/security.md) before you put a real password in it: it says what Sufox protects
against and, as plainly, what it does not.

## What it does

- **Approval for every privileged command**, in a window the agent cannot reach. Each argument is shown
  separately, with hidden characters made visible. Destructive commands and production servers ask you to
  type the server name.
- **Passwords stay out of reach.** Kept in your system keychain, in an encrypted vault file, or in
  [Arx](docs/adr/0008-arx.md). Never in command lines, environment, files, output or logs.
- **The right server or nothing.** You check a server's fingerprint once; after that Sufox connects only
  to a machine that proves that key, using its own copy of the connection settings. Editing
  `~/.ssh/config` later changes nothing.
- **Clear outcomes.** Exit status, output, or an honest "unknown" if the connection dropped mid-command.
  Privileged commands are never retried automatically.
- **Batches**: several commands, one decision; you can untick steps. The first failure stops the rest.
- **File changes with a diff** against the file as it is on the server now, with a backup.
- **Temporary permissions**: allow one exact command for one agent session for a while. Off for
  production by default.
- **Lock and Emergency stop**: refuse everything, revoke permissions, stop running commands.
- **Servers from Arx**: while Arx is unlocked, Sufox adds and updates servers from its server items by
  itself and links their sudo passwords. Keep the server's host key in the item (field `host key`) and
  nothing is left to do by hand; otherwise compare the fingerprint once.
- **This computer too**: add it from "Add a server" → "This computer", store its sudo password, and
  agents ask for sudo here the same way (`sufox sudo local -- dnf upgrade`). The password goes from Sufox
  straight into sudo, and sudo keeps nothing cached for other programs ([ADR 0009](docs/adr/0009-this-computer.md)).
- **Two modes without a password**: [Restricted](docs/adr/0007-restricted-and-remote.md) (the server
  allows only listed commands) and Sufox Remote (the server checks a signed, short-lived permit for each
  command). One button sets the server up: Sufox logs in once with your own access,
  creates an account of its own and switches to it.
- **Activity log** of every request, decision and result.

It does not: hand out passwords, run shell command lines or interactive programs, approve anything from
a terminal, or manage teams. It also cannot make a command you approved safe.

## Install

Requirements: Linux x64, OpenSSH client, WebKitGTK 4.1 and GTK 3 (present on current GNOME/KDE desktops),
`libayatana-appindicator` for the tray. To build: [Bun](https://bun.sh) ≥ 1.4 and podman (the desktop app
is compiled in a container, so you need no development packages).

```sh
bun install --frozen-lockfile
bun tools/build.ts sufox          # dist/sufox: broker, CLI and MCP server in one file
bun tools/build.ts remote         # dist/sufox-remote-linux-*: the server-side gate for Sufox Remote
tools/build-desktop.sh            # dist/sufox-desktop: the approval app
sudo packaging/linux/install.sh   # or without sudo, into ~/.local/bin
sufox init                        # creates local state, starts the broker, installs autostart
sufox doctor                      # shows what works here and what it means for security
```

Installing with `sudo` is the better choice: programs running as you cannot then replace Sufox, and it
installs the rule that lets approvals ask for your system password (see
[packaging/linux](packaging/linux/README.md)).

## First server

```sh
sufox hosts import        # opens the app on the Servers page
```

1. **Add a server** from your SSH config or by hand.
2. Compare the **fingerprint** with a source you trust (hosting panel, server console) and confirm.
3. Enter the **sudo password** (or link an Arx item) and press **Test on the server**.

Servers kept in [Arx](docs/adr/0008-arx.md) need none of this: connect Arx in Settings and sign in, and
its server items appear on the Servers page by themselves, with the password linked. One whose Arx item
has a `host key` field (the server's `.pub` line or `SHA256:` fingerprint) is ready at once; the others
wait for you to compare the fingerprint.

Then try it:

```sh
sufox sudo web-1 -- id -u
```

The window comes up, you approve, and the command prints `0`.

## Connect an agent

```sh
sufox setup claude        # Claude Code   (runs: claude mcp add --scope user … sufox mcp)
sufox setup codex         # Codex         (runs: codex mcp add sufox -- … mcp)
sufox setup cursor        # Cursor        (writes ~/.cursor/mcp.json)
sufox setup claude --print   # show what would be done, change nothing
```

Each prints a short block of instructions to paste into the agent's rules file. Details:
[integrations/](integrations). Any other agent can use the CLI:

```sh
sufox sudo web-1 --reason "pick up the new config" -- systemctl reload nginx
sufox exec web-1 -- df -h                       # without sudo, as the SSH user
sufox write web-1 /etc/nginx/conf.d/site.conf --from ./site.conf
sufox batch web-1 --file plan.json              # {"reason": "...", "commands": [{"command": "nginx", "args": ["-t"]}, …]}
sufox requests list | show <id> | wait <id> | cancel <id>
```

`--json` gives machine-readable output. Exit status: `0` success; the remote command's own status when it
ran and failed; `64` usage; `65` denied; `66` timed out; `69` broker unavailable or locked; `75` still
waiting for approval; `76` outcome unknown; `78` not set up.

MCP tools: `list_hosts`, `get_host_info`, `exec`, `sudo_exec`, `sudo_batch`, `batch_status`, `write_file`,
`request_status`, `cancel_request`, `list_permissions`. None returns or accepts a secret.

## What is supported

|               | Supported                                                      | Not supported                                                                                    |
| ------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Your computer | Linux x64 with a graphical session                             | macOS, Windows, WSL; approving without a desktop                                                 |
| Servers       | Linux, sudo 1.9, POSIX login shell, direct SSH                 | Jump hosts (`ProxyJump`/`ProxyCommand`), non-Linux targets                                       |
| sudo setups   | Password, `NOPASSWD`, cached logins, `use_pty`                 | `requiretty`, second factors, `timestamp_timeout=0`                                              |
| Commands      | One program with fixed arguments                               | Shell lines, pipes, editors, database shells (shells and interpreters can be allowed per server) |
| SSH keys      | Key files, SSH agent, certificates, a dedicated key per server | Passphrase prompts, hardware keys without an agent                                               |

Sufox checks a server when you add it and refuses what it cannot do safely, with the reason.

## How it is built

| Part                                    | Where                                 |
| --------------------------------------- | ------------------------------------- |
| Policy, request state machine, audit    | `packages/core`                       |
| Password transport and remote execution | `packages/executor`                   |
| SSH config import, host keys, quoting   | `packages/ssh`                        |
| Keychain, encrypted file, Arx           | `packages/vault`                      |
| Local sockets with peer credentials     | `packages/ipc`, `packages/platform`   |
| Broker, CLI, MCP server (one binary)    | `apps/daemon`, `apps/cli`, `apps/mcp` |
| Desktop app (Tauri 2, React, Tailwind)  | `apps/desktop`                        |
| Server-side gate for Sufox Remote       | `apps/remote`                         |

Documents: [security for users](docs/security.md) · [threat model](docs/threat-model.md) ·
[feasibility report](docs/research/feasibility.md) · [decisions](docs/adr/README.md).

## Development

```sh
bun run typecheck
bun run lint
bun test packages                      # unit tests, no containers
bun test tests                         # integration and security tests; need podman
SUFOX_TEST_DISTROS=debian bun test tests/security    # one target distribution instead of three
tools/uitest/smoke.sh                  # the real desktop app, in a container with a virtual display
bun tests/manual/agent-flow.ts claude  # a real Claude Code session through MCP (uses your account)
bun tests/manual/agent-flow.ts codex   # the same with Codex
```

For Arx integration tests, set `SUFOX_ARX_REPO` to a local Arx checkout with dependencies installed.

Tests use generated passwords and throwaway containers only. They never touch your keychain, your SSH
configuration, your agents' settings or your desktop.

## Known limits

- "Confirm with the system" (polkit) is implemented and **untested**.
- The desktop app was exercised in a container, not yet in a real GNOME or KDE session (tray, notifications,
  locked screen).
- A hostile program running as you, outside a sandbox, is not contained: see
  [docs/security.md](docs/security.md).
- No packages, signing or updater yet.
