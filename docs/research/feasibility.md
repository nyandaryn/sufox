# Feasibility report (R01–R09)

Checked on 2026-12-14. Everything below marked **measured** was run on the versions listed here, with
generated test passwords, against throwaway containers. Nothing was run against a real server or a real
credential. Where something was not run, it says **not tested**.

| Component               | Version                                                                                                                                     |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Client OS               | Fedora 44, Linux 7.3, KDE Plasma (Wayland)                                                                                                  |
| Bun                     | 1.4.5                                                                                                                                       |
| OpenSSH client          | 10.2p1                                                                                                                                      |
| Targets (containers)    | Debian 12 (sudo 1.9.13p3, dash), Ubuntu 24.04 (sudo 1.9.15p5, dash), Alpine 3.22 (sudo 1.9.17p2, BusyBox ash); see `tests/fixtures/target/` |
| Tauri                   | 2.x (`tauri` crate 2, WebKitGTK 4.1 2.54.3)                                                                                                 |
| MCP SDK                 | `@modelcontextprotocol/server` 2.5.0                                                                                                        |
| Claude Code / Codex CLI | 2.1.346 / 0.172.0                                                                                                                           |

## Summary

| #   | Question                                                                               | Result                                                                                                                                                                                                                          | Decision                                                                                                                                                                                       |
| --- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R01 | Is the OS keychain a safe vault?                                                       | Works on Linux with a Secret Service. It is **not** a boundary against other programs of the same user. Headless: unavailable.                                                                                                  | Three vault providers; the keychain is honest about what it protects; an encrypted vault file and Arx cover the cases the keychain does not. No plaintext fallback. ADR 0001.                  |
| R02 | Can a sudo password be delivered without the command, the agent or the logs seeing it? | Yes, within the tested configurations: 20 scenarios × 3 distributions pass. Naive `sudo -S <command>` is rejected.                                                                                                              | Go. Authenticate with `sudo -S -v`, run with a separate `sudo -n`. Unsupported sudo setups are refused before a password is sent. ADR 0004.                                                    |
| R03 | Is there a trust boundary between a local agent and the broker/UI?                     | Partly. Agent and admin channels are separate and the admin channel is closed to everything but the desktop app the broker itself started. A hostile program running as the same user, outside a sandbox, is **not** contained. | Two sockets, kernel peer credentials, one-time token for the UI, non-dumpable processes, optional OS authentication (polkit) for approvals. Limits documented in `docs/security.md`. ADR 0002. |
| R04 | Can `~/.ssh/config` be used without becoming an attack path?                           | Yes, as a one-time import. At run time nothing from it is consulted.                                                                                                                                                            | Snapshot + pinned host keys + `-F /dev/null`. Supported/ignored/unsupported directives are listed. ADR 0003.                                                                                   |
| R05 | Does a Tauri approval app work?                                                        | Yes on Linux: window, tray, show-on-request, notification without command text. Verified with the real binary in a container with a virtual display.                                                                            | Tauri 2 app, started only by the broker. No GUI means no approval: requests expire. ADR 0005.                                                                                                  |
| R06 | Do Claude Code and Codex work through MCP without secrets?                             | MCP server works over stdio; no tool returns or accepts a secret; waiting is bounded and resumable.                                                                                                                             | `sufox mcp` + `sufox setup claude                                                                                                                                                              | codex | cursor`. ADR 0005. |
| R07 | Packaging, autostart, updates                                                          | One Bun-compiled `sufox` binary, one Tauri binary, one gate binary for servers. systemd user unit. No updater.                                                                                                                  | Linux x64 only in this release. Signing, packages and updates are open (owner decisions).                                                                                                      |
| R08 | Data model and recovery                                                                | SQLite with compare-and-set transitions; restart never re-runs anything.                                                                                                                                                        | ADR 0006.                                                                                                                                                                                      |
| R09 | Is there something better than a password with full sudo?                              | Yes: exact `NOPASSWD` rules for a dedicated account (Restricted), and signed per-command permits checked on the server (Sufox Remote).                                                                                          | Both implemented; recommended over Password Mode for production. ADR 0007.                                                                                                                     |

## Platform matrix

|                                 | Linux x64 (desktop session)                                                     | Linux headless                    | macOS           | Windows / WSL   |
| ------------------------------- | ------------------------------------------------------------------------------- | --------------------------------- | --------------- | --------------- |
| Broker, CLI, MCP                | measured                                                                        | measured (container)              | not tested      | not tested      |
| System keychain                 | measured with GNOME Keyring; KWallet not tested                                 | unavailable (measured), by design | not tested      | not tested      |
| Encrypted vault file            | measured                                                                        | measured                          | not tested      | not tested      |
| Arx                             | measured (local Arx server)                                                     | measured                          | not tested      | not tested      |
| Peer credentials on sockets     | measured (`SO_PEERCRED`)                                                        | measured                          | not implemented | not implemented |
| Desktop app                     | measured in a container (Xvfb); not run in the developer's own session          | no approvals possible             | not built       | not built       |
| OS authentication for approvals | implemented with polkit; **not tested** (the policy file needs root to install) | —                                 | not implemented | not implemented |

**Supported in this release: Linux x64 with a graphical session.** `sufox doctor` reports any other platform
as unsupported. macOS and Windows need their own work on peer identity, autostart and OS authentication,
and their own measurements; nothing here should be read as evidence about them.

Versions the tests actually exercised: OpenSSH client 10.2p1; sudo 1.9.13p3, 1.9.15p5 and 1.9.17p2 on the targets. Older versions
are not tested, and no minimum is claimed.

## R01. System keychain (`Bun.secrets`)

Measured in a Fedora 44 container with GNOME Keyring as the Secret Service.

- `Bun.secrets.set/get/delete` work from the Bun runtime and from the compiled `sufox` binary (the desktop
  smoke test reads the sudo password through it).
- **Same-user access, no prompt.** After `Bun.secrets.set({service: "sufox-exp", ...})`, another program of
  the same user ran `secret-tool search --all service sufox-exp` and got the secret in clear text. There
  is no per-application ACL in the Secret Service API: an unlocked keyring answers every client on the
  user's session bus.
- **Headless.** Without a session bus the call fails (`Cannot spawn a message bus without a machine-id`).
  Sufox reports the keychain as unavailable and stops. It does not write the secret anywhere else.
- **Locked keyring.** The Secret Service decides whether to prompt; Sufox neither sees nor handles that
  prompt. Not measured with a locked keyring.
- macOS Keychain ACLs and Windows Credential Manager: not tested.

Consequence: the keychain protects against a stolen disk and against other OS users. It does not protect
against a program running as you. Sufox says this next to the keychain in the UI and in `sufox doctor`
(status `warn`), and offers two stores that hold up better:

- **Encrypted vault file**: Argon2id (64 MiB, 3 passes) + AES-256-GCM, the key exists only in the broker's
  memory after you type the passphrase in the desktop app. Works headless. Measured.
- **Arx**: the secret stays in a zero-knowledge password manager; Sufox keeps a link.

## R02. Password transport

Rejected: `ssh host "echo PW | sudo -S cmd"` and any variant where the password travels in a command line,
an environment variable, a temporary file, or the standard input of the approved command. With
`sudo -S <command>`, a command that reads stdin can receive the password whenever sudo did not consume
it (cached credentials, `NOPASSWD`), and sudo's prompt text mixes into stderr.

Chosen (details in ADR 0004):

1. A fixed POSIX `sh` wrapper runs on the target. Request data arrives as quoted positional parameters.
2. `sudo -n -v` asks whether a password is needed at all. If not, none is sent.
3. Only if sudo says a password is required does the wrapper print a `READY` marker carrying a per-run
   nonce. The broker, which by then has verified the pinned host key on this very connection, writes the
   password as one line. The shell builtin `read` takes it, `sudo -S -v` validates it, the variable is
   cleared. `-v` runs no command.
4. The approved command runs through a second `sudo -n` with stdin from `/dev/null`.
5. `sudo -k` drops the cached authorisation afterwards.

Measured on Debian, Ubuntu and Alpine (`tests/security/password-transport.test.ts`), each with a canary
password searched for in every place listed:

| Scenario                                                                                                        | Result                                                                                                                                                                      |
| --------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Correct password                                                                                                | Command runs as root. Canary absent from: output, target command's argv, environment and stdin, remote process list during the run, local `ssh` argv and environment        |
| `NOPASSWD` (all commands or one command)                                                                        | Password never requested from the vault; target stdin is empty                                                                                                              |
| Credentials already cached for the user                                                                         | No password sent                                                                                                                                                            |
| Wrong password                                                                                                  | One attempt, `AUTH_FAILED`, nothing runs, no retry                                                                                                                          |
| `timestamp_timeout=0` (sudo never caches)                                                                       | Refused: step 4 cannot work, and Sufox does not fall back to `sudo -S <command>`                                                                                            |
| `requiretty`                                                                                                    | Refused before any password is sent                                                                                                                                         |
| Command not permitted by sudoers                                                                                | Reported `SUDO_NOT_ALLOWED`, not executed                                                                                                                                   |
| `use_pty`                                                                                                       | Works; password still not visible to the command                                                                                                                            |
| Arguments with quotes, spaces, `$`, newlines, globs                                                             | Arrive byte for byte                                                                                                                                                        |
| A command that prints the password it guessed                                                                   | Scrubbed from output (second line of defence only)                                                                                                                          |
| A command that reads the run's nonce from the process list and forges the `READY` marker (on a `NOPASSWD` host) | No password is requested from the vault or sent. Found while writing the threat model: before the fix the broker answered the forged marker; the test fails without the fix |
| Large output                                                                                                    | Bounded, marked `truncated`                                                                                                                                                 |
| Time limit, cancel                                                                                              | Remote process stopped; stop confirmed by the host or reported `unknown`                                                                                                    |
| Connection lost mid-run                                                                                         | `unknown`; never retried                                                                                                                                                    |
| Host key differs from the pin                                                                                   | Stops before the password; `passwordSent: false`                                                                                                                            |
| Unprivileged `exec`                                                                                             | sudo is not touched                                                                                                                                                         |

Limits found:

- **Shared sudo timestamps.** With `Defaults timestamp_type=global` (or `!tty_tickets` on old versions)
  the authorisation from step 3 is usable by every process of that SSH user on the target until step 5.
  The credential test detects it and the host shows a warning. On such a host, anything else running as
  the SSH user can use sudo during an approved command.
- **PAM modules that are not a password** (OTP, push, fingerprint on the server): not supported. The
  precheck reports what sudo said and stops.
- **sudo I/O logging on the target** (`log_input`): `sudo -S -v` reads the password from a pipe, not a
  terminal; sudo's input log covers terminal input of the _command_. Not measured against a target with
  `log_input` enabled. Treat such a target as untested.
- **Login shells that are not POSIX** (fish, csh): a quoting round-trip probe runs when the host is
  registered; hosts that fail it are rejected.
- **A root-owned `sudo` only.** The wrapper uses the absolute path found by the probe; if it is not owned
  by root the host is rejected, since anything else could collect the password.

Go, for the configurations above. Everything else is refused with an explanation, not attempted.

## R03. Local isolation and identity

Measured on Linux:

- Two Unix sockets in a `0700` directory, each `0600`. The server reads the peer's uid, pid from the
  kernel (`SO_PEERCRED`) and refuses other uids.
- The **agent channel** serves a fixed list of methods (`packages/shared/src/protocol.ts`). Approving,
  reading credentials, changing hosts or settings are not on it. A test calls every admin method name and
  a few hostile ones (`__proto__`) on the agent channel: all `FORBIDDEN`.
- The **admin channel** accepts one peer: the desktop app process that this broker started, identified by
  pid + start time from the kernel **and** a 32-byte token written to that process's stdin. A program that
  merely runs the same binary, or knows the socket path, is refused and the attempt is recorded.
- The broker and the desktop app set `PR_SET_DUMPABLE=0`. Measured for the broker with
  `kernel.yama.ptrace_scope=0`: another process of the same user is refused on `/proc/<pid>/mem`,
  `/proc/<pid>/environ` and `/proc/<pid>/exe`. The kernel applies the same check to `ptrace` attach
  (ptrace(2)); attaching a debugger was not tried separately.
- Client identity: the peer process and its ancestors are read from `/proc`. A known agent binary among
  the ancestors is shown as _observed_; a name sent by the client is _self-reported_; otherwise
  _unverified_. Nothing is ever shown as verified.

What does not hold against a hostile, unsandboxed program of the same user (not a bug in Sufox; the OS
gives one user one trust domain):

- It can read the system keychain (R01).
- It can replace `sufox`, `sufox-desktop` or the systemd unit if they are installed in a place the user can
  write, or edit `~/.config` to start its own broker.
- Under X11 it can send synthetic clicks and keys to the Sufox window. Under Wayland it cannot, short of
  the compositor's own automation interfaces.
- WebKit's helper processes are separate programs; `PR_SET_DUMPABLE` on the main process does not cover
  them. The secrets typed in the window pass through the web process.

What Sufox adds on top: approvals can require **OS authentication** (polkit: your password or fingerprint
in the system's own dialog), which a same-user program cannot answer. Implemented; **not tested**, because
installing the policy file needs root on the development machine. Until the policy is installed, a setting
that requires OS authentication makes those approvals fail closed.

Decision on "Bun or a native component": the broker stays in Bun. `SO_PEERCRED` and `prctl` are reached
through `bun:ffi`. The UI is native (Rust) for the parts that matter: it holds the token, talks to the
socket and exposes only an allowlisted call to the page.

## R04. OpenSSH configuration

- **Discovery** reads `~/.ssh/config` and its `Include`s as text to list concrete aliases. Wildcard
  patterns are rules, not servers, and are not offered.
- **Import** runs `ssh -G <alias>` once, when the owner asks in the desktop app, and shows the result.
  `ssh -G` evaluates `Match exec`, which runs local commands: if the configuration contains one, Sufox asks
  first.
- Each effective setting is classified:
  - _carried over_: `HostName`, `Port`, `User`, `IdentityFile` (files that exist), `CertificateFile`,
    `IdentityAgent` (a socket path, `none`, or the session's agent);
  - _ignored on purpose_ and shown as such: `HostKeyAlias`, `KnownHostsCommand` (host keys come only from
    the pin), `ControlMaster`/`ControlPath` (every run opens its own connection), `LocalCommand` (never
    run), `ForwardAgent`, `ForwardX11`, `LocalForward`/`RemoteForward`/`DynamicForward`,
    `SendEnv`/`SetEnv`, `RequestTTY`, `PKCS11Provider`/`SecurityKeyProvider` (hardware keys work only
    through an SSH agent);
  - _unsupported, host rejected_: `ProxyJump`, `ProxyCommand`, `RemoteCommand`, an `IdentityFile` or
    `IdentityAgent` given through a token or variable Sufox does not expand, an invalid port. A proxy is a
    second machine that carries the session; supporting it needs its own identity pinning.
- **Host key.** `ssh-keyscan` output is shown next to what `known_hosts` says (match / conflict / new). The
  owner confirms; those keys are pinned in Sufox's database and bound to the host record by a hash kept
  in the vault, so editing the database does not move a host.
- **At run time**: `ssh -F /dev/null`, `StrictHostKeyChecking=yes`, a `UserKnownHostsFile` written for
  that run with only the pinned keys, `BatchMode=yes`, no multiplexing, no forwarding, no PTY. Changing
  `~/.ssh/config` or `known_hosts` afterwards changes nothing. Measured: a changed host key gives
  `HOST_KEY_MISMATCH` with no password sent; a database edit gives `HOST_IDENTITY_CHANGED`.
- The remote command line is one string for the login shell; each argument is single-quoted
  (`packages/ssh/src/quote.ts`) and a round-trip probe checks the shell honours it.
- Targets must be Linux with a root-owned `sudo` in a system directory and a `/bin/sh` whose `printf` is
  a builtin (otherwise the password would show up in a process list). The probe rejects anything else.

Not supported: jump hosts, connection sharing, Windows OpenSSH, WSL. `ssh-agent` is used when the
imported host relies on it; a dedicated key per host can be generated in the app.

## R05. Desktop app

Tauri 2, WebKitGTK. Measured with the release binary in a Fedora container under Xvfb
(`tools/uitest/smoke.sh`), driven with real pointer and keyboard events:

- The broker starts the app on the first request that needs a person; the app authenticates and
  subscribes; `sufox daemon status` shows it connected.
- Approval of a single request, typed confirmation for a destructive command on a production server,
  denial of a batch, approval of a file write after the diff against the live file, adding a server by
  hand with fingerprint confirmation, entering and testing a password, Emergency stop while a command was
  running (remote process gone, broker locked).
- Closing the window hides it to the tray; a new request shows it again.
- The page has no Tauri API except listening to events. Its only command, `admin_call`, forwards a fixed
  list of method names (`tests/integration/desktop-contract.test.ts` keeps the list equal to the
  broker's).

Not measured: tray icon behaviour on GNOME/KDE panels, the window on a locked screen, notifications on
the developer's real desktop (tests run with notifications off after they once reached the real
notification area). On a locked screen no approval is possible; requests expire.

Fallback policy: no graphical session, or the app is not installed → requests are created, nobody can
approve them, they expire and the agent gets `APPROVAL_TIMEOUT` with a hint. There is no terminal approval
path, because a terminal is where the agent lives.

## R06. MCP, Claude Code, Codex

- `sufox mcp` serves stdio MCP with: `list_hosts`, `get_host_info`, `exec`, `sudo_exec`, `sudo_batch`,
  `batch_status`, `write_file`, `request_status`, `cancel_request`, `list_permissions`. None takes or
  returns a secret; none approves anything.
- Tool calls wait up to 45 s by default (110 s at most) and then return `pending_approval` with the
  request id; the agent continues with `request_status`. This fits Claude Code's and Codex's tool
  timeouts without holding a call open for minutes.
- Session identity: the MCP server is a child of the agent, so the broker anchors the session to the
  agent's process. Measured under Claude Code: shown as _observed: Claude Code_.
- Setup: `claude mcp add --scope user sufox -- <sufox> mcp`; `codex mcp add sufox -- <sufox> mcp`;
  Cursor `~/.cursor/mcp.json`. `sufox setup <agent> --print` shows what would be done.
- Sandboxes: an agent sandbox that blocks Unix sockets outside the workspace also blocks Sufox; the tool
  returns `BROKER_UNAVAILABLE`. That is the correct failure.

Measured through the MCP SDK client against the real server and broker (`tests/integration/e2e.test.ts`).

Real agents, 2026-12-14 (`tests/manual/agent-flow.ts`: the agent runs non-interactively with only the
Sufox MCP server configured, against a temporary broker and a throwaway container; a script stands in for
the person and approves):

| Agent               | Result                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude Code 2.1.346 | Listed hosts, called `sudo_exec` for `id -u` on `web-1` with the reason it was given, received `0`. The broker showed the session as _observed: Claude Code_ (self-reported name `claude-code`). One request, `succeeded`, exit 0. The password did not appear in the agent's output.                                                                                                                                                                                                                      |
| Codex CLI 0.172.0   | Same flow through `codex exec`: one `sudo_exec` request, `succeeded`, exit 0, reply `0`; session shown as _observed: Codex_ (self-reported name `codex-mcp-client`). Two things had to be set for a non-interactive run: a model the signed-in account may use, and `mcp_servers.sufox.default_tools_approval_mode = "approve"`, because `codex exec` cannot ask its own "allow this MCP tool?" question and otherwise refuses the call ("MCP tool call requires approval, but approval policy is never"). |
| Cursor              | Not exercised. The configuration format was taken from its documentation.                                                                                                                                                                                                                                                                                                                                                                                                                                  |

## R07. Packaging

- `bun build --compile` produces `sufox` (CLI, broker, MCP server) and `sufox-remote` (the server-side gate;
  glibc and musl, x64 and arm64 targets). Both are compiled with `.env` and `bunfig.toml` autoloading
  off, so files in the working directory cannot inject code. `BUN_BE_BUN=1` would make a compiled binary
  act as plain Bun; for the gate, sudo's `env_reset` (forced in the generated sudoers rule) removes it.
- The desktop app is built in a container with the WebKitGTK development packages
  (`tools/build-desktop.sh`); the host needs only the runtime libraries.
- `sufox init` creates the state directory (`0700`), starts the broker and installs a systemd user unit.
- State: `~/.local/share/sufox` (database, vault file, per-host keys), runtime sockets in
  `$XDG_RUNTIME_DIR/sufox`.
- Not done: distribution packages, code signing, an updater, a system-wide install owned by root (which
  would close the "replace the binary" gap in R03). These are owner decisions.

## R08. Data model

SQLite (`bun:sqlite`, WAL). Requests move through
`pending_approval → approved → executing → succeeded | failed | unknown`, with `denied`, `expired`,
`cancelled`, `rejected` as other ends. Every transition is a single `UPDATE … WHERE status = ?`, so two
actors cannot both win. An approval is consumed exactly once. On restart: `executing` becomes `unknown`,
`approved` becomes `cancelled`, `pending_approval` becomes `expired`; nothing runs again. Output is kept
in memory for 30 minutes and never written to disk; the database keeps redacted arguments. The audit log
is a hash chain: tamper-evident, not tamper-proof. See ADR 0006.

## R09. Beyond passwords

|                                      | Password Mode                             | Restricted Access Mode                                                                      | Sufox Remote                                                          |
| ------------------------------------ | ----------------------------------------- | ------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| What the server trusts               | The password of an account with full sudo | An SSH key that can run only listed commands                                                | A signature over one exact command, valid for seconds                 |
| If the client machine is compromised | Attacker can do anything sudo allows      | Attacker can run the listed commands                                                        | Attacker needs the signing key, and the server's policy still applies |
| If the SSH key leaks                 | Nothing without the password              | The listed commands                                                                         | Nothing: the key reaches only the gate, which wants a permit          |
| Server setup                         | None                                      | One root-run script: account, `restrict` key, exact `NOPASSWD` rules, checked with `visudo` | One root-run script plus the gate binary                              |
| Enforced on the server               | No                                        | Yes, by sudoers                                                                             | Yes, by the gate: signature, audience, lifetime, replay, policy       |

Both are implemented and measured in containers (`tests/integration/modes.test.ts`): the Restricted
account can run exactly the listed commands; the Remote gate rejects replayed, expired, mis-addressed,
unsigned and out-of-policy permits and runs nothing for a key without a permit.

Recommendation: Password Mode for getting started and for servers you cannot change; Restricted or Remote
for production.

## Blockers and scope

No blocker remains for Linux x64 with a desktop session within the configurations listed under R02 and
R04. Open items that need the owner or other hardware:

1. polkit policy installation and a test of OS authentication.
2. A run of the desktop app in a real session (tray, notifications, locked screen).
3. macOS and Windows: not started.
4. Packaging, signing, updates, licence.
5. Real-world sudo setups not covered: PAM second factors, `log_input`, sudo-rs, doas.
