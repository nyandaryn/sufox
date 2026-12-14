# Threat model

What Sufox defends, against whom, where the boundaries are, and what is left over. Measurements behind
these statements are in `docs/research/feasibility.md`; the plain-language version for users is
`docs/security.md`.

## What is protected

| Asset                                        | Why it matters                                                                         |
| -------------------------------------------- | -------------------------------------------------------------------------------------- |
| sudo passwords and other credentials         | Whoever has one has root on that server without asking anyone                          |
| The decision to approve                      | An approval that an agent can produce is no approval                                   |
| What was approved                            | The command that runs must be the command the person saw, on the server the person saw |
| Server identity                              | A password sent to the wrong machine is a leaked password                              |
| Standing permissions, host records, settings | Widening any of them widens what runs without a question                               |
| The Sufox Remote signing key                 | It authorises commands on every server that trusts it                                  |
| The audit log                                | The record of what was asked, decided and done                                         |

## Who attacks

**A. The agent itself, misled.** A capable AI agent with a shell on the user's machine, following
injected instructions from a web page, a repository or a tool result. It runs as the user. It can call
every Sufox tool and CLI command, read any file the user can, start processes, and try anything it can
think of. This is the main adversary, and the one Sufox is built for.

**B. Text.** Content the agent passes along: a "reason" written to persuade, a command padded with
invisible characters, output from a server crafted to look like a Sufox marker.

**C. The network.** Someone between the user and the server, or someone who has taken over the server's
address.

**D. The target server**, after compromise: it tries to learn the password or to make Sufox report a
result that did not happen.

**E. Other local users** of the same computer.

**F. Malicious code running as the user**, unsandboxed and written for the purpose (not a misled
assistant): malware. Partly out of reach of any user-level tool; see "What is not defended".

## Trust boundaries

```
 agent (untrusted)              broker (trusted)                   desktop app (trusted)
 CLI / MCP server  ──agent.sock──▶  policy, state machine  ◀──admin.sock──  started by the broker,
 any local program                  vault access, audit                     one-time token
                                        │
                                        │ OpenSSH, pinned host key
                                        ▼
                                   target server (trusted only to be itself)
```

1. **Agent channel → broker.** Everything arriving here is untrusted: names, reasons, arguments,
   claimed identity. The channel offers a fixed set of methods; none of them approves, reveals,
   configures or unlocks.
2. **Broker → desktop app.** The admin channel serves only the app process the broker started
   (kernel-reported pid and start time, plus a token given to that process alone).
3. **Person → desktop app.** The decision is a click or typed text in that window, optionally confirmed by
   the operating system's own authentication dialog.
4. **Broker → server.** The connection is built from the verified snapshot only; the pinned host key is
   checked by the connection that will carry the secret.
5. **Server → broker.** Output is data. Control markers carry a per-run random nonce; the one marker that
   asks for a secret is accepted only before the command starts.

## Invariants

Each one is enforced in code and has a test.

| #   | Invariant                                                                                                                                                       | Where                                                                   |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| I1  | No agent-facing call returns a secret, accepts a secret, or approves a request                                                                                  | `apps/daemon/src/agent.ts`, `apps/mcp`; `daemon.test.ts`, `e2e.test.ts` |
| I2  | Without an approval (or a standing permission the person created) nothing privileged runs: deny, timeout, lock, no UI, broker restart all end without execution | `packages/core/src/broker.ts`; `broker.test.ts`                         |
| I3  | What runs is byte-for-byte what was shown: the approval carries a digest of the full request, re-checked before execution                                       | `specDigest`; `broker.test.ts`                                          |
| I4  | An approval is used once; a request cannot run twice                                                                                                            | `consumeGrant`, compare-and-set transitions                             |
| I5  | A password is released only after this connection proved the pinned host key and the server's sudo asked for a password                                         | `packages/executor/src/run.ts`; `password-transport.test.ts`            |
| I6  | The password is never in an argument list, environment, file, the command's stdin, output, the database or logs                                                 | wrappers, scrubber; canary tests                                        |
| I7  | Host records cannot be redirected by editing the database: endpoint, keys and credential link are bound by a hash in the vault                                  | `checkBinding`; `broker.test.ts`                                        |
| I8  | Requests are isolated by session: one client cannot read, cancel or use another's requests or permissions                                                       | `resolveSession`; `daemon.test.ts`                                      |
| I9  | Client identity is never presented as verified                                                                                                                  | `ClientIdentity.status`                                                 |
| I10 | A privileged command is never retried automatically; an uncertain outcome is reported as `unknown`                                                              | `run.ts`, `recordOutcome`                                               |
| I11 | No fallback to a weaker secret store; an unavailable or locked vault stops the operation                                                                        | `packages/vault`                                                        |
| I12 | Commands that take input, start shells or interpreters are refused by default                                                                                   | `packages/core/src/policy.ts`                                           |

## Attacks and answers

### From the agent (A) and from text (B)

| Attack                                                                                 | Answer                                                                                                                                                       |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Ask for the password                                                                   | No such call exists (I1)                                                                                                                                     |
| Approve its own request                                                                | Not on the agent channel; the admin channel refuses every process but the app (boundary 2). Attempts are audited as `admin.refused`                          |
| Run `sufox-desktop` itself to get an admin connection                                  | Without the token the app is only a launcher. The token exists in the broker's memory and in the stdin of the one process the broker started                 |
| Read the token or a decrypted secret from memory                                       | Broker and app are non-dumpable: `/proc/<pid>/mem`, `environ` and ptrace are refused for same-user processes                                                 |
| Change the request after approval                                                      | Requests are immutable; the digest is checked at approval and again at execution (I3)                                                                        |
| Replay an approval                                                                     | Consumed once (I4)                                                                                                                                           |
| Flood the user with requests until one is approved by reflex                           | Per-session rate limit; three denials put the session in a cool-down; batches show every item                                                                |
| A reason that lies ("routine cleanup")                                                 | Shown as "given by the agent (unverified)", below the command; risk hints come from the command, not from the reason                                         |
| Invisible or right-to-left characters, lookalike arguments                             | Every argument is shown separately with control and invisible characters spelled out                                                                         |
| Hide intent in `bash -c "…"`, `python -c`, `sh script`                                 | Refused by default; the owner can allow interpreters per host, and such commands never get standing permissions                                              |
| Pretend to be another agent                                                            | The name a client sends is "self-reported"; what the kernel shows is "observed"; neither is "verified" (I9)                                                  |
| Use another session's permission                                                       | Permissions are tied to the session's anchor process (pid + start time)                                                                                      |
| Edit `~/.ssh/config` or `known_hosts` to redirect a host                               | Not read at run time; the snapshot and pinned keys are used (boundary 4)                                                                                     |
| Edit Sufox's database to redirect a host or swap its credential                        | Binding hash in the vault (I7): `HOST_IDENTITY_CHANGED`                                                                                                      |
| Put a fake `ssh`/`sudo` first in `PATH`, or set `LD_PRELOAD` for the broker's children | System binaries come from fixed root-owned locations; children get a clean environment                                                                       |
| Drop a `bunfig.toml` or `.env` where the broker starts                                 | Autoloading is compiled out                                                                                                                                  |
| Pre-create or replace the sockets                                                      | They live in a `0700` directory; a live broker's socket is not taken over; other uids are refused                                                            |
| Make the user approve a file write that looks harmless                                 | The approver must load the current file; the diff is against the live content, and the write is refused if the file changed since (hash check on the server) |
| Wait for a permission and then ask for something close to it                           | Permissions match exact arguments position by position; patterns must be written by the person                                                               |

### From the network (C)

| Attack                        | Answer                                                                                                                                                                                                                                                                                                                                    |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Impersonate the server        | `StrictHostKeyChecking=yes` against pinned keys only; no trust-on-first-use at run time; the password is not sent (I5)                                                                                                                                                                                                                    |
| First contact interception    | Possible in principle, as for any SSH client. The app shows the scanned fingerprints next to what `known_hosts` already holds and asks the person to compare with a trusted source. A server synced from Arx is pinned without the person only with a host key or fingerprint written in its Arx item, and then only the key that matches |
| Downgrade or option injection | The command line is fixed; `-F /dev/null`                                                                                                                                                                                                                                                                                                 |

### From the server (D)

| Attack                                    | Answer                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Read the password in the approved command | The command's stdin is `/dev/null`; authentication is a separate step that runs no command (I6)                                                                                                                                                                                                                                                                                                                                                              |
| Forge wrapper markers in output           | Markers carry a per-run nonce, so ordinary output cannot collide with them. The nonce is visible in the server's process list, so the approved command itself can imitate a marker: `READY` (the only marker that releases anything) is honoured once, as the first marker, before anything runs; a forged final status is replaced by the wrapper's own, which always comes last. Measured: a command forging `READY` on a `NOPASSWD` host gets no password |
| A replaced `sudo` that records passwords  | A root-compromised server can do that with any client. The probe requires a root-owned `sudo` in a system directory. Restricted and Remote modes send no password                                                                                                                                                                                                                                                                                            |
| Hang forever                              | Time limit, then a confirmed stop or `unknown`                                                                                                                                                                                                                                                                                                                                                                                                               |
| Return megabytes of output                | Bounded, flagged `truncated`                                                                                                                                                                                                                                                                                                                                                                                                                                 |

### Other local users (E)

Sockets, state directory, key files and the vault file are private to the user (`0700`/`0600`); the
broker refuses peers with another uid.

## What is not defended

Stated plainly, because the difference between "a misled agent" and "malware as you" is the difference
between what Sufox promises and what it cannot.

1. **Malicious code running as the user, outside any sandbox (F).** It can read the system keychain; it
   can replace user-writable binaries or the autostart unit; under X11 it can inject clicks into the
   Sufox window; it can log keys in X11. Mitigations that exist: the encrypted vault file and Arx keep
   secrets out of the keychain; approvals can require OS authentication (polkit), which such code cannot
   answer; a root-owned install prevents binary replacement; Wayland blocks synthetic input. None of this
   makes a compromised account safe.
2. **An approved command is trusted completely.** `systemctl restart app` runs whatever the unit says
   now. Risk levels are hints. If an agent could write the script, the unit or the config earlier,
   approving the harmless-looking command executes its work.
3. **Unprivileged access.** An agent that can already `ssh` to the server with the user's keys does not
   need Sufox for anything the SSH user may do. Sufox guards the step to root.
4. **A compromised server** can misuse a password typed into it, in any tool. Use Restricted or Remote
   mode where that matters.
5. **Shared sudo timestamps on the server** (`timestamp_type=global`): during an approved command, other
   processes of the SSH user can use sudo. Detected and shown as a warning.
6. **The audit log is tamper-evident, not tamper-proof.** Someone with the user's file access can rewrite
   it whole or truncate the end.
7. **Availability.** A local program can keep the broker busy, kill it, or delete its state. Requests then
   fail; nothing runs.
8. **Side channels in the UI stack.** WebKit helper processes are outside the non-dumpable flag; secrets
   typed in the window pass through the web process.

## Residual risk by mode

|                                      | Password                  | Restricted                         | Remote                                      |
| ------------------------------------ | ------------------------- | ---------------------------------- | ------------------------------------------- |
| Secret that can leak from the client | sudo password (full root) | SSH key limited to listed commands | Signing key (commands within server policy) |
| Server enforces limits               | No                        | Yes                                | Yes                                         |
| Server compromise learns             | The password              | Nothing reusable                   | Nothing reusable                            |
