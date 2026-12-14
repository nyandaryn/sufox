# 0004. Password transport

Status: accepted, 2026-12-14. This was the blocking question (R02).

## Context

`sudo` wants a password from a terminal or, with `-S`, from standard input. The approved command also has
a standard input. If both are the same stream, whichever reads first wins: when sudo needs no password
(cached, `NOPASSWD`) the command receives it.

## Decision

A fixed POSIX `sh` program (`packages/executor/src/wrappers.ts`) runs on the server. It is a constant;
request data arrives only as single-quoted positional parameters.

```
sudo -n -v                 # does sudo want a password at all?
  no  -> marker NOAUTH      # nothing is requested from the vault
  yes -> marker READY       # broker writes one line: the password
         read p; printf '%s\n' "$p" | sudo -S -v -p ''; p=      # authenticate, run nothing
         sudo -n -v         # did it stick? otherwise NOCACHE and stop
sudo -n -l -u USER -- CMD…  # allowed by sudoers? otherwise NOTALLOWED and stop
marker START
sudo -n -u USER -- CMD… </dev/null          # the approved command; stdin is empty
sudo -k
marker DONE:<status>
```

- Markers are `SUFOX:<nonce>:<NAME>` on stderr, with a random nonce per run.
- `printf` must be a shell builtin (checked), so the password is never an argument of a process.
- The broker releases the password only on `READY`, only as the first marker, only once, and only after
  OpenSSH on this connection accepted the pinned host key. A `READY` printed later (for example by the
  approved command, which can read the nonce from the process list) is ignored.
- The original stdin stays open on descriptor 3 as a control channel for one thing: a cancel token. It is
  closed for the command.
- Output is bounded, and the known secret is removed from it in plain, base64, hex and URL encodings as a
  second line of defence.
- Outcomes are `completed`, `not_started` (certainly did not run) or `unknown` (may have run). There is
  no retry.

Refused, with an explanation, before any password is sent: `requiretty`, sudo that does not cache
(`timestamp_timeout=0`), a `sudo` binary not owned by root, a login shell that alters arguments, a user
without sudo rights. A wrong password is tried once.

## Rejected

- `echo PW | sudo -S cmd`: argv and stdin leaks.
- `SUDO_ASKPASS` with a helper script: needs the secret in a file or environment on the server.
- A pseudo-terminal and typing the password at the prompt: prompt detection is locale- and PAM-dependent,
  and the password would be echoed or logged on misdetection.
- Temporary `NOPASSWD` rules: changes the server's policy and needs the password to install anyway.

## Cost

Servers whose sudo never caches cannot be used in Password mode. On servers with
`timestamp_type=global` the cached authorisation is briefly usable by other processes of the same server
account; this is detected and shown. The window between authentication and the command is two process
starts long.
