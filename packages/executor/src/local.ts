/**
 * This computer as a target: privileged runs without SSH.
 *
 * On a server the agent is somewhere else; here it runs as the same user, next to Sufox. That changes two
 * things, and this file is about them:
 *
 *  - No user-owned process may hold the password. The remote wrapper reads it into a shell variable; here
 *    any program of the user could attach to that shell (ptrace) and read it. So the broker, which is not
 *    dumpable, writes the password straight into `sudo -S`, a setuid program the user cannot attach to.
 *  - sudo's cached authorisation must not exist for anything else of the user to use. Every call is
 *    `sudo -k`: sudo ignores any cached authorisation, asks for the password, and does not cache it
 *    afterwards. So there is no window in which another program of the user could run sudo without a
 *    password, whatever `timestamp_type` says. The password is given for each call instead.
 *
 * The password is one line on sudo's standard input, which is closed after it (a file's new content
 * follows it for a file write). sudo reads it byte by byte up to the newline, so the command reads
 * nothing of it. Each call runs in a new session without a terminal (`setsid`), so sudo never prompts on
 * one.
 *
 * Unprivileged commands and the probe carry no secret: they go through the same wrappers as on a server,
 * started by `/bin/sh` here instead of by a login shell there (`localPrepare`).
 *
 * Outcomes follow `runOnTarget`: completed, not_started (certainly did not run), unknown.
 */
import { readFileSync } from 'node:fs';
import { constants } from 'node:os';
import { SufoxError, scrubSecret } from '@sufox/shared';
import type { PreparedSsh } from '@sufox/ssh';
import { type CompletedOutcome, FILE_ERRORS, type NotStartedOutcome, type Operation, type Outcome, type UnknownOutcome } from './run.ts';
import { FILE_WRITE_SCRIPT } from './wrappers.ts';

export interface LocalContext {
  setsidPath: string;
  sudoPath: string;
  env: Record<string, string>;
  secret?: () => Promise<Uint8Array>;
  timeoutMs: number;
  maxOutputBytes: number;
  signal?: AbortSignal;
  stopGraceMs?: number;
}

/**
 * For `runOnTarget` and `probeHost` on this computer: with `sshBinary` set to `setsid`, the command line
 * meant for a server's login shell is run by `/bin/sh` here, in a new session without a terminal.
 */
export function localPrepare(env: Record<string, string>): () => PreparedSsh {
  return () => ({ args: ['/bin/sh', '-c'], env, cleanup() {} });
}

/** Whether this process may gain privileges at all: with no_new_privs set, setuid sudo cannot work. */
export function noNewPrivileges(): boolean {
  try {
    return /^NoNewPrivs:\s*1\s*$/m.test(readFileSync('/proc/self/status', 'utf8'));
  } catch {
    return false;
  }
}

async function quick(ctx: LocalContext, argv: string[], input?: Uint8Array, timeoutMs = 20_000): Promise<{ code: number; out: string; err: string }> {
  const proc = Bun.spawn([ctx.setsidPath, ...argv], { stdin: input ? 'pipe' : 'ignore', stdout: 'pipe', stderr: 'pipe', env: ctx.env });
  if (input && proc.stdin) {
    try {
      proc.stdin.write(input);
      await proc.stdin.end();
    } catch {
      // sudo did not read it; the exit status says why
    }
  }
  const timer = setTimeout(() => proc.kill('SIGKILL'), timeoutMs);
  try {
    const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    return { code, out, err };
  } finally {
    clearTimeout(timer);
  }
}

class Bounded {
  private chunks: Uint8Array[] = [];
  private size = 0;
  truncated = false;
  constructor(private readonly limit: number) {}
  push(chunk: Uint8Array): void {
    const room = this.limit - this.size;
    if (room <= 0) {
      if (chunk.length > 0) this.truncated = true;
      return;
    }
    const part = chunk.length > room ? chunk.slice(0, room) : chunk.slice();
    if (chunk.length > room) this.truncated = true;
    this.chunks.push(part);
    this.size += part.length;
  }
  text(): string {
    return new TextDecoder('utf-8', { fatal: false }).decode(Buffer.concat(this.chunks));
  }
}

type Refusal = 'password' | 'wrong' | 'nonewprivs' | 'tty' | 'denied' | 'other';

/** What sudo said when it did not do what was asked. */
function classify(err: string): Refusal {
  const e = err.toLowerCase();
  if (e.includes('incorrect password') || e.includes('try again')) return 'wrong';
  if (e.includes('password is required') || e.includes('authentication is required')) return 'password';
  if (e.includes('no new privileges') || e.includes('effective uid is not 0')) return 'nonewprivs';
  if (e.includes('tty') || e.includes('terminal')) return 'tty';
  if (e.includes('not allowed') || e.includes('not in the sudoers') || e.includes('may not run sudo') || e.trim() === '') return 'denied';
  return 'other';
}

function refusal(why: Refusal, detail: string): SufoxError {
  switch (why) {
    case 'wrong':
      return new SufoxError('AUTH_FAILED', 'sudo rejected the stored password. Nothing was executed. Update the credential in the Sufox UI; it will not be retried automatically.');
    case 'password':
      return new SufoxError('CREDENTIAL_MISSING', 'sudo on this computer asks for a password and none is stored for it');
    case 'nonewprivs':
      return new SufoxError(
        'UNSUPPORTED_CONFIGURATION',
        'the Sufox broker runs with "no new privileges" (an old service set it, or a sandboxed program started the broker), so sudo cannot work from it; run "sufox daemon stop", then "sufox init" to update its service and start it again',
      );
    case 'tty':
      return new SufoxError('UNSUPPORTED_CONFIGURATION', 'sudo on this computer requires a terminal (requiretty); Sufox runs without one');
    case 'denied':
      return new SufoxError('SUDO_NOT_PERMITTED', 'the sudo policy on this computer does not allow this command for this user');
    default:
      return new SufoxError('UNSUPPORTED_CONFIGURATION', 'sudo on this computer answered in a way Sufox does not support; nothing was run', { sudo: detail.trim().slice(0, 300) });
  }
}

export async function runLocalPrivileged(op: Operation, ctx: LocalContext): Promise<Outcome> {
  const started = Date.now();
  let passwordSent = false;
  const notStarted = (error: SufoxError): NotStartedOutcome => ({ kind: 'not_started', error, passwordSent, durationMs: Date.now() - started });
  if (op.type === 'exec' || op.type === 'remote') return notStarted(new SufoxError('INTERNAL', 'not a privileged local operation'));
  if (ctx.signal?.aborted) return notStarted(new SufoxError('CANCELLED', 'cancelled before execution'));
  const s = ctx.sudoPath;
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const runAs = op.type === 'sudo' ? op.runAs : 'root';
  const argv =
    op.type === 'file' ? ['/bin/sh', '-c', FILE_WRITE_SCRIPT, 'sufox-file', nonce, op.path, op.contentSha256, op.baseSha256 ?? '-', op.mode, op.backup ? '1' : '0'] : op.type === 'sudo' ? op.argv : [];
  // `sudo -l <command>` answers "would this run" without running it; bare `-l` lists, for a credential test.
  const check = ['-k', '-l', ...(argv.length > 0 ? ['-u', runAs, '--', ...argv] : [])];

  // 1. Without a password: allowed as it is (NOPASSWD), or why not.
  const free = await quick(ctx, [s, '-n', ...check]);
  let password: Uint8Array | null = null;
  let secretText: string | null = null;
  try {
    if (free.code !== 0) {
      const why = classify(free.err);
      if (why !== 'password') return notStarted(refusal(why, free.err));
      if ((op.type === 'sudo' || op.type === 'file') && op.auth === 'none') return notStarted(refusal('password', ''));
      if (!ctx.secret) return notStarted(refusal('password', ''));
      // 2. With the password: right password, and allowed.
      let bytes: Uint8Array;
      try {
        bytes = await ctx.secret();
      } catch (e) {
        return notStarted(e instanceof SufoxError ? e : new SufoxError('VAULT_UNAVAILABLE', 'the credential could not be read'));
      }
      try {
        if (bytes.includes(0x0a) || bytes.includes(0x0d) || bytes.includes(0)) {
          return notStarted(new SufoxError('UNSUPPORTED_CONFIGURATION', 'passwords containing line breaks cannot be used'));
        }
        password = new Uint8Array(bytes.length + 1);
        password.set(bytes);
        password[bytes.length] = 0x0a;
        secretText = new TextDecoder().decode(bytes);
      } finally {
        bytes.fill(0);
      }
      passwordSent = true;
      const checked = await quick(ctx, [s, '-S', '-p', '', ...check], password);
      if (checked.code !== 0) return notStarted(refusal(classify(checked.err), checked.err));
    }
    if (op.type === 'credential_test') {
      return { kind: 'completed', exitCode: 0, stdout: '', stderr: '', truncated: false, durationMs: Date.now() - started, passwordSent, flags: password ? [] : ['NOAUTH'] };
    }
    if (ctx.signal?.aborted) return notStarted(new SufoxError('CANCELLED', 'cancelled before execution'));
    // 3. The command itself. The prompt carries the nonce: a second one means the password was refused.
    const prompt = `SUFOX:${nonce}:PW\n`;
    const sudoArgv = password ? [s, '-S', '-k', '-p', prompt, '-u', runAs, '--', ...argv] : [s, '-n', '-k', '-u', runAs, '--', ...argv];
    return await command(op, ctx, sudoArgv, { nonce, prompt, password, secretText, started });
  } finally {
    password?.fill(0);
    secretText = null;
  }
}

async function command(
  op: Operation,
  ctx: LocalContext,
  argv: string[],
  p: { nonce: string; prompt: string; password: Uint8Array | null; secretText: string | null; started: number },
): Promise<Outcome> {
  const passwordSent = p.password !== null;
  const out = new Bounded(ctx.maxOutputBytes);
  const err = new Bounded(ctx.maxOutputBytes);
  const input = op.type === 'file' || p.password !== null;
  const proc = Bun.spawn([ctx.setsidPath, ...argv], { stdin: input ? 'pipe' : 'ignore', stdout: 'pipe', stderr: 'pipe', env: ctx.env });
  let stopRequested: 'cancel' | 'timeout' | null = null;
  let forced = false;
  let grace: ReturnType<typeof setTimeout> | null = null;
  const stop = (why: 'cancel' | 'timeout') => {
    if (stopRequested) return;
    stopRequested = why;
    // sudo passes the signal on to the command and then ends with it.
    proc.kill('SIGTERM');
    grace = setTimeout(() => {
      forced = true;
      proc.kill('SIGKILL');
    }, ctx.stopGraceMs ?? 4000);
  };
  const timer = setTimeout(() => stop('timeout'), ctx.timeoutMs);
  const onAbort = () => stop('cancel');
  ctx.signal?.addEventListener('abort', onAbort, { once: true });
  if (input && proc.stdin) {
    try {
      if (p.password) proc.stdin.write(p.password);
      if (op.type === 'file') proc.stdin.write(op.content);
      await proc.stdin.end();
    } catch {
      // sudo is gone already; the exit path says why
    }
  }
  const pumpOut = (async () => {
    for await (const c of proc.stdout as ReadableStream<Uint8Array>) out.push(c);
  })();
  const pumpErr = (async () => {
    for await (const c of proc.stderr as ReadableStream<Uint8Array>) err.push(c);
  })();
  let exitCode: number;
  try {
    exitCode = await proc.exited;
    await Promise.allSettled([pumpOut, pumpErr]);
  } finally {
    clearTimeout(timer);
    if (grace) clearTimeout(grace);
    ctx.signal?.removeEventListener('abort', onAbort);
  }
  const durationMs = Date.now() - p.started;
  const scrub = (t: string) => {
    const s = t.split(p.nonce).join('');
    return p.secretText ? scrubSecret(s, p.secretText) : s;
  };
  let rawErr = err.text();
  if (rawErr.split(p.prompt).length > 2) {
    // Asked twice: the password was refused just now, and the command did not start.
    return { kind: 'not_started', error: refusal('wrong', ''), passwordSent, durationMs };
  }
  rawErr = rawErr.replace(p.prompt, '');
  let stdout = scrub(out.text());
  let stderr: string;
  const truncated = out.truncated || err.truncated;

  if (op.type === 'file') {
    const marker = new RegExp(`\\n?SUFOX:${p.nonce}:FILE:([A-Z]+)\\n?`, 'g');
    const found = [...rawErr.matchAll(marker)].map((m) => m[1] as string);
    stderr = scrub(rawErr.replace(marker, ''));
    const fileMarker = found.at(-1);
    if (fileMarker !== 'OK') {
      const known = fileMarker ? FILE_ERRORS[fileMarker] : undefined;
      const error = known
        ? new SufoxError(known[0], known[1])
        : new SufoxError('INTERNAL', `the file could not be written${fileMarker ? ` (${fileMarker})` : ''}; the original is unchanged`, { stderr: stderr.slice(0, 300) });
      return { kind: 'not_started', error, passwordSent, durationMs };
    }
    stdout = '';
  } else stderr = scrub(rawErr);

  const signal = proc.signalCode;
  if (stopRequested) {
    if (forced) {
      const o: UnknownOutcome = {
        kind: 'unknown',
        error: new SufoxError('EXECUTION_UNKNOWN', 'a stop was requested but the command did not end; it may still be running'),
        stdout,
        stderr,
        truncated,
        passwordSent,
        durationMs,
        stopRequested,
      };
      return o;
    }
    const done: CompletedOutcome = { kind: 'completed', exitCode: signal ? 143 : exitCode, stdout, stderr, truncated, durationMs, passwordSent, flags: [], stopped: stopRequested };
    return done;
  }
  return { kind: 'completed', exitCode: signal ? 128 + (signalNumber(signal) ?? 0) : exitCode, stdout, stderr, truncated, durationMs, passwordSent, flags: [] };
}

function signalNumber(name: string | number): number | null {
  if (typeof name === 'number') return name;
  const n = (constants.signals as Record<string, number>)[name];
  return typeof n === 'number' ? n : null;
}
