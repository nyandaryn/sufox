# 0009. This computer as a host

Status: accepted, 2026-12-14. Asked for by the owner: Sufox should also keep the sudo password of the
computer it runs on, so agents can ask for sudo here the way they do on a server.

## Context

Everything else in Sufox assumes the agent and sudo are on different machines: the password travels over
a verified SSH connection to a server the agent cannot reach. Here the agent runs as the same user on the
same computer as Sufox. Two things that are safe on a server are not safe here:

- **A user-owned process holding the password.** The server-side wrapper (ADR 0004) reads the password
  into a shell variable and pipes it to `sudo -S -v`. On this computer any program of the user can attach
  to that shell (Fedora ships `kernel.yama.ptrace_scope=0`) and read it.
- **sudo's credential cache.** The wrapper authenticates with `sudo -v`, runs the command with `sudo -n`
  and drops the cache with `sudo -k`. In between, the cache is valid; on a server nothing else of that user
  is likely to run, here the agent is. sudoers keys the cache by terminal, parent process and session, but
  `timestamp_type=global` hands it to every process of the user.

## Decision

A host has a kind: `ssh` (a server) or `local` (this computer; at most one, added from "Add a server" →
"This computer"). A local host has no address, port (stored as `0`) or host key; it is usable once added,
in Password mode only. Its password is stored like a server's (keychain, vault file or an Arx link) and
tested with "Test". The kind is part of the host's binding, so turning a server into this computer in the
database stops the host.

Privileged runs (`packages/executor/src/local.ts`):

- **The broker itself writes the password into `sudo -S`.** The broker is not dumpable; sudo is setuid and
  cannot be attached to by the user. No shell or helper of the user's ever holds the password.
- **Every call is `sudo -k`.** sudo ignores any cached authorisation, asks for the password and does not
  cache it afterwards. There is no window in which another program could use sudo without the password,
  whatever `timestamp_type` says; a cache the user already has is not used either.
- Three calls per command: `sudo -n -k -l <cmd>` (allowed without a password?), `sudo -S -k -l <cmd>` with
  the password (right password, allowed?), then `sudo -S -k -p <nonce prompt> -u <user> -- <cmd>` with the
  password. A second nonce prompt means the password was refused and the command did not start. The
  password is one line on stdin, which is then closed; sudo reads it byte by byte up to the newline, so the
  command reads nothing of it. A file write sends the new content after that line, through the same
  `FILE_WRITE_SCRIPT` as on a server.
- Each call runs in a new session without a terminal (`setsid`), so sudo never prompts on one.
- Unprivileged commands and the probe carry no secret and reuse the server wrappers, run by `/bin/sh` here
  instead of a login shell there.

setuid sudo cannot work from a process with `no_new_privs`, so the systemd user unit no longer sets
`NoNewPrivileges=yes`, nor `LockPersonality=` and `RestrictSUIDSGID=`: they are seccomp filters, and in a
user service systemd can install those only by turning `no_new_privs` on. They protected nothing of
Sufox's: the broker gains no privileges by itself. After
updating, run `sufox init` again and restart the broker; `sufox doctor` and the host's check say so if the
broker still runs with it.

Measured in a Debian container as an unprivileged user with a sudo password
(`tests/integration/local.test.ts`): the command does not read the password; another process of the user
cannot use sudo during or after a run, also with `timestamp_type=global`; a cache the user primed is not
used; wrong or missing password, NOPASSWD, a refused command, a file write, cancel.

## Rejected

- Reusing the server wrapper through a local `/bin/sh`: the shell holds the password, and the cache is
  valid between `sudo -v` and `sudo -k`.
- `SUDO_ASKPASS` with a helper program: the helper is the user's process holding the password.
- pkexec/polkit: a different policy from the sudoers the owner already has, and it wants an agent on the
  desktop session.

## Cost

Each command asks sudo three times and checks the password twice; each check is an authentication sudo
may log. A command cannot read standard input (as on a server). Commands run as the user Sufox runs as.
