# 0003. SSH configuration and host identity

Status: accepted, 2026-12-14.

## Context

Users already have `~/.ssh/config`. It is also a file any program of the user can edit, and it can run
local commands (`ProxyCommand`, `Match exec`, `LocalCommand`, `KnownHostsCommand`). A password must not
follow a configuration that changed after the owner looked at it.

## Decision

Configuration is an **import source**, not a run-time input.

1. _Discover_: parse the files as text and list concrete aliases. No `ssh` is run.
2. _Inspect_: on the owner's request in the app, run `ssh -G <alias>` once, classify every relevant
   setting as carried over, ignored, or unsupported, and scan the host keys. If the configuration contains
   `Match exec`, ask before running `ssh -G`.
3. _Verify_: the owner compares the fingerprints (shown next to what `known_hosts` says) and confirms.
4. _Freeze_: hostname, port, user, identity files, agent choice and the accepted host keys are stored. A
   SHA-256 over that snapshot plus the credential reference and mode settings is stored in the vault
   (`binding/<hostId>`) and checked before every use.

Every run uses the system `ssh` with `-F /dev/null`, `StrictHostKeyChecking=yes`, a known-hosts file
written for that run from the pinned keys, `BatchMode=yes`, `IdentitiesOnly=yes` when key files are
listed, no multiplexing, no forwarding, no terminal, and a clean environment. The remote command is one
string in which each argument is single-quoted; a probe at registration checks that the login shell
returns arguments byte for byte.

Unsupported settings reject the host: `ProxyJump`, `ProxyCommand`, `RemoteCommand`, identity sources given
through tokens or variables Sufox does not expand.

## Rejected

- Using the user's configuration at run time: one edited line redirects a password.
- `StrictHostKeyChecking=accept-new` or `no`: trusts whoever answers first.
- An SSH library instead of the system client: less tested than OpenSSH for exactly the part that matters,
  and would not support agents and certificates the way the user's setup does.
- Supporting jump hosts by passing `ProxyJump` through: the jump host is a second identity to pin.

## Cost

Hosts behind bastions cannot be used yet. A legitimate key rotation requires verifying the host again in
the app. Changes in `~/.ssh/config` are not picked up until re-import.
