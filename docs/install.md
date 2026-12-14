# Install Sufox with a coding agent

Use this guide when the user has asked you to install Sufox on their own desktop.
If you cannot run local commands, guide them through the same steps and say what remains unverified.

## 1. Check the machine

- Require Linux x86_64 with an active graphical desktop. Stop on WSL, other platforms or headless hosts.
- Check for an existing installation, broker and MCP entry. Preserve existing data and settings.
  Ask before upgrading, replacing any entry or changing system packages.
- Check Git, Bun >= 1.4, rootless Podman, OpenSSH client, GTK 3, WebKitGTK 4.1 and
  libayatana-appindicator (tray). Use the distribution's package manager for missing dependencies
  with permission. Podman must be able to pull and build the desktop builder image.
- Never ask for passwords, tokens or private keys. Leave authentication, vault configuration,
  fingerprint checks, server changes and approval dialogs to the user.

## 2. Build from source

Use a fresh directory and the official repository. Inspect README.md, docs/security.md,
tools/build.ts, tools/build-desktop.sh and packaging/linux/install.sh before running them.
Record the checkout commit. Stop on errors. Do not execute scripts fetched separately from the web.

```sh
git clone https://github.com/nyandaryn/sufox.git
cd sufox
git rev-parse HEAD
bun install --frozen-lockfile
bun tools/build.ts sufox
bun tools/build.ts remote
tools/build-desktop.sh
```

## 3. Install and start

Explain the choice. For a system install, have the user review the installer and run
`sudo packaging/linux/install.sh` in their own terminal. This installs root-owned binaries
and the polkit policy. System confirmation is experimental. Do not run sudo on their behalf.

For a user install, explain that other programs running as this user can replace the binaries
and system confirmation is unavailable. With the user's agreement, run the following without sudo.

```sh
packaging/linux/install.sh
export PATH="$HOME/.local/bin:$PATH"
```

Ensure the selected installation is first on PATH. Tell the user if PATH needs to persist.
Run as the desktop user. Explain that init enables autostart. Use `sufox init --no-autostart`
instead if requested.

```sh
command -v sufox
sufox init
sufox doctor
```

## 4. Connect the requested client

Choose only the user's client. Preview with `sufox setup codex --print` (replace `codex`
with `claude` for Claude Code or `cursor` for Cursor). Explain the user-scope change,
preserve other MCP entries and run the same command without `--print` once approved.
Show the suggested rules. Ask before editing a rules file. CLI-only users can skip MCP.
Restart the client if needed and check that the sufox tools are available.

## 5. Hand off to the user

Run `sufox hosts import` to open Servers. The user chooses Add a server and either This computer
or a direct SSH server. Have them verify any SSH fingerprint independently and configure credentials
only in Sufox. Do not read their SSH or vault files or perform server setup on your own.

Offer a test on the user's chosen configured host. With permission, request
`sufox sudo HOST_ALIAS -- id -u` using its real alias. Only the user can choose Approve once.
An approved successful test prints 0. Respect denials. For unknown outcomes, check state before any retry.
Summarize the installed version, client configuration, doctor warnings, and any unfinished steps.
Redact personal paths, host identities and credentials. Do not claim success for skipped checks.
