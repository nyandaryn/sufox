# Security: what Sufox does and does not do

Sufox lets an AI agent ask for a privileged command on your server. You see the server and the exact
command in the Sufox window and decide. If you approve, Sufox runs it and returns the result. The agent
never receives the password.

This page says what that protects you from, what it does not, and how to set it up for the strongest
result. The technical version is `docs/threat-model.md`.

## What you can rely on

- **The agent cannot get the password.** No command or tool returns it. It is not in command lines,
  environment variables, files, logs, command output or the database. Tests search all of those for a
  marker password on three Linux distributions.
- **The agent cannot approve its own request.** Approval happens only in the Sufox window. The agent's
  side has no approve, unlock or configure command, and the channel the window uses is closed to every
  other program.
- **What you approve is what runs.** The request cannot change after you see it, runs at most once, and
  runs on the server whose fingerprint you checked. If the server's key changes, Sufox stops before
  sending anything.
- **No answer means no.** A request you do not answer expires. A locked Sufox, a closed window, a missing
  desktop, a broker restart: none of them runs anything.
- **Uncertain is reported as uncertain.** If the connection drops while a command runs, Sufox says the
  outcome is unknown. It never retries a privileged command by itself.

## What Sufox cannot do for you

- **It cannot make an approved command safe.** A command you approve runs as root. `systemctl restart app`
  starts whatever the service file says at that moment. If something changed that file earlier, you are
  approving that too. The risk label is a hint from a fixed list of rules, and it can be wrong in both
  directions.
- **It does not guard what your SSH key can already do.** If an agent can run `ssh server` with your
  keys, it can do everything your server account may do without sudo. Sufox guards the step to root.
- **It does not contain malware.** Sufox is built against an AI agent that was tricked into misbehaving.
  A hostile program written for the purpose and running as you, with no sandbox, is a different case: see
  the next section.

## Programs running as you

Your operating system treats every program you run as you. A program that is out to get you, running
under your account without a sandbox, can do the following, and Sufox by itself cannot stop it:

- **Read your system keychain.** On Linux, once the keyring is unlocked, any of your programs can read any
  entry without a question. This was measured, not assumed.
- **Replace Sufox** if it is installed somewhere your account can write (for example `~/.local/bin`).
- **Click in the Sufox window** on X11, where any program can send fake input to any window. Wayland does
  not allow this.

What you can do about it, strongest first:

1. **Turn on "Confirm with the system"** (Settings → Approval). Approvals then need your password or
   fingerprint in the operating system's own dialog, which other programs cannot answer. It needs the
   polkit rule from `packaging/linux`, installed by root. This feature is implemented but **has not been
   tested**: the author could not install the rule. Until you install it and see "OS confirmation: ok" in
   `sufox doctor`, treat it as unproven. If you switch it on without the rule, approvals that need it are
   refused, not waved through.
2. **Keep passwords out of the keychain.** Use the **encrypted vault file** (you choose a passphrase; the
   key lives only in Sufox's memory, which other programs of yours cannot read) or **Arx**.
3. **Install Sufox as root** (`sudo packaging/linux/install.sh`) so that your own programs cannot replace
   it.
4. **Use Wayland.**
5. **Run agents in their sandbox.** A sandboxed agent cannot do most of the above anyway.
6. **Prefer Restricted or Remote mode** for servers that matter: then there is no all-powerful password on
   your computer to steal.

`sufox doctor` shows which of these apply to your setup.

## The three ways Sufox can get root

| Mode             | What your computer holds                                                  | What a thief of that could do           | Server setup                               |
| ---------------- | ------------------------------------------------------------------------- | --------------------------------------- | ------------------------------------------ |
| **Password**     | The sudo password of an account with full sudo                            | Anything on that server                 | None                                       |
| **Restricted**   | An SSH key that may run only the exact commands you listed                | Those commands                          | One step in the app, or one script by hand |
| **Sufox Remote** | A signing key; the server checks a fresh signature for each exact command | Commands the server's own policy allows | One step in the app, or one script by hand |

To set a server up for Restricted or Remote mode, press **Set up the server** in its card. You give a login
of your own that is root or may use sudo (and its sudo password, used once and not stored). Sufox creates
a separate account for itself on the server, with a key only Sufox holds, and switches to it after
checking that it works. It never replaces the keys of your own login, and refuses to use root or an
account that already has someone's keys. If you prefer, the same card shows the script to run yourself.

In Restricted and Remote modes the limits are enforced by the server, so they hold even if your computer
is compromised. Password mode is the easiest start and the weakest.

## The sudo password of this computer

You can add the computer Sufox runs on as a host and store its sudo password. Here the agent runs next to
Sufox, as you, so Sufox handles this password more strictly than a server's: it writes it straight into
`sudo` (no shell or helper program of yours ever holds it), and every call uses `sudo -k`, so sudo keeps
no authorisation in its cache that another program of yours could use, during the command or after it.
What remains: the password is in the store you chose (see below), and whatever you approve runs as root.

## Choosing where passwords live

| Store                | Protects against                                                                   | Does not protect against                                        |
| -------------------- | ---------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| System keychain      | A stolen disk, other users of the computer                                         | Any program running as you                                      |
| Encrypted vault file | The above, and other programs running as you while Sufox keeps its memory private  | Someone who learns your passphrase; a keylogger in your session |
| Arx                  | The above; the password stays in your password manager and Sufox keeps only a link | Someone who learns your Arx master password                     |

Sufox never falls back from one store to a weaker one. If the store is locked or missing, the request
fails and tells you so.

## Things worth knowing

- **Who is asking.** The window shows what Sufox knows about the program that made the request:
  _observed_ (the operating system shows a known agent program started it), _self-reported_ (a name the
  program gave), or _unverified_. None of these is proof. Decide by the server and the command.
- **The reason is the agent's words.** It can be wrong or written to persuade.
- **Shells and scripts.** `bash -c …`, `python -c …`, `sh script.sh` are refused unless you allow them for
  a server, because the command line says little about what will happen. If you allow them, each run
  needs a typed confirmation and can never be "allowed without asking".
- **"Allow without asking" permissions** cover one agent session, one server, one command with exactly
  those arguments, for at most 8 hours. They are off for production servers by default. Emergency stop
  revokes all of them.
- **File changes.** Sufox shows the difference against the file as it is on the server now. If the file
  changes before the write, the write is refused. A copy of the old file is kept on the server.
- **Servers where sudo remembers you everywhere.** Some servers are set up so that one sudo login covers
  every session of that user (`timestamp_type=global`). While an approved command runs there, other
  programs of that server account can use sudo too. Sufox detects this when it tests the password and
  warns you.
- **Activity log.** It records requests, decisions and outcomes, never passwords or output. It can show
  that records were removed or edited in the middle. It cannot show that the oldest or newest records
  were cut off, and it cannot stop someone with access to your files from rewriting all of it.
- **Emergency stop** denies everything waiting, revokes all permissions, asks servers to stop running
  commands, and locks Sufox. It does not undo what a command already did.

## Supported setups

- Your computer: Linux x64 with a desktop session. Nothing else has been tested.
- Servers: Linux with sudo 1.9 and a POSIX login shell, reachable directly over SSH (no jump hosts).
  Sufox checks a server when you add it and tells you if it cannot be used safely.
- Not supported: sudo that needs a second factor or a terminal, sudo that never remembers a login
  (`timestamp_timeout=0`), interactive commands (editors, database shells), jump hosts, macOS, Windows.

## Reporting a problem

If you find a way to make Sufox run something that was not approved, reveal a credential, or approve a
request from the agent's side, that is a security bug. Report it privately to the maintainer before
publishing details.
