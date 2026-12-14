/**
 * Runs one of the fixed wrappers on a target through the system OpenSSH client and turns what happens
 * into an outcome that never pretends to know more than it does:
 *
 *   completed    the remote command ran; exit status and bounded output are known
 *   not_started  the command certainly did not run (connection, host key, authentication, sudo policy)
 *   unknown      the command may have run or may still be running (connection lost, unconfirmed stop)
 *
 * The password, when one is needed, is fetched lazily: only after this connection has verified the pinned
 * host key and the remote sudo has reported that it requires a password.
 */
import { REDACTED, SufoxError, scrubSecret } from '@sufox/shared';
import { classifySshFailure, type PreparedSsh, prepareSsh, type SshTarget, shQuote } from '@sufox/ssh';
import { EXEC_WRAPPER, FILE_WRITE_SCRIPT, SUDO_WRAPPER } from './wrappers.ts';

export type Operation =
  | { type: 'exec'; argv: string[] }
  | { type: 'sudo'; argv: string[]; runAs: string; auth: 'pw' | 'none' }
  | {
      type: 'file';
      path: string;
      content: Uint8Array;
      contentSha256: string;
      baseSha256: string | null;
      mode: string;
      backup: boolean;
      auth: 'pw' | 'none';
    }
  | { type: 'credential_test' }
  /** Sufox Remote: the server-side gate verifies the signed grant and runs what it names. */
  | { type: 'remote'; gatePath: string; grantLine: Uint8Array; nonce: string };

export interface RunContext {
  sshBinary: string;
  runtimeDir: string;
  baseEnv: Record<string, string>;
  authSock?: string | undefined;
  /** Remote absolute path of sudo, pinned when the host was probed. */
  sudoPath: string;
  /**
   * Returns the sudo password as UTF-8 bytes. Called at most once, and only if the remote asks.
   * The executor overwrites the buffer after writing it.
   */
  secret?: () => Promise<Uint8Array>;
  timeoutMs: number;
  maxOutputBytes: number;
  /** Abort = cancel. The executor asks the remote wrapper to stop the command, then drops the link. */
  signal?: AbortSignal;
  /** How long to wait for the remote side to confirm a stop before giving up. */
  stopGraceMs?: number;
  /** How long the remote may take to get from connect to a status marker. */
  handshakeTimeoutMs?: number;
  /** Test hook: replaces the ssh preparation. */
  prepare?: (target: SshTarget) => PreparedSsh;
}

export interface CompletedOutcome {
  kind: 'completed';
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  durationMs: number;
  /** Whether a password left the vault for this run. */
  passwordSent: boolean;
  /** Present when the run was stopped on request and the remote confirmed it. */
  stopped?: 'cancel' | 'timeout';
  /** Flags the remote reported (e.g. `TSGLOBAL` from a credential test). */
  flags: string[];
}

export interface NotStartedOutcome {
  kind: 'not_started';
  error: SufoxError;
  passwordSent: boolean;
  durationMs: number;
}

export interface UnknownOutcome {
  kind: 'unknown';
  error: SufoxError;
  stdout: string;
  stderr: string;
  truncated: boolean;
  passwordSent: boolean;
  durationMs: number;
  stopRequested?: 'cancel' | 'timeout';
}

export type Outcome = CompletedOutcome | NotStartedOutcome | UnknownOutcome;

function remoteCommand(op: Operation, nonce: string, sudoPath: string): string {
  const sh = (script: string, params: string[]) => `/bin/sh -c ${shQuote(script)} sufox ${params.map(shQuote).join(' ')}`;
  switch (op.type) {
    case 'exec':
      return sh(EXEC_WRAPPER, [nonce, ...op.argv]);
    case 'sudo':
      return sh(SUDO_WRAPPER, [nonce, sudoPath, op.runAs, op.auth, 'cmd', ...op.argv]);
    case 'credential_test':
      return sh(SUDO_WRAPPER, [nonce, sudoPath, 'root', 'pw', 'test']);
    case 'remote':
      // With a forced command on the server this string is ignored; without one it starts the same gate.
      return `${shQuote(op.gatePath)} exec`;
    case 'file':
      return sh(SUDO_WRAPPER, [
        nonce,
        sudoPath,
        'root',
        op.auth,
        'file',
        '/bin/sh',
        '-c',
        FILE_WRITE_SCRIPT,
        'sufox-file',
        nonce,
        op.path,
        op.contentSha256,
        op.baseSha256 ?? '-',
        op.mode,
        op.backup ? '1' : '0',
      ]);
  }
}

class Capture {
  private chunks: Uint8Array[] = [];
  private size = 0;
  truncated = false;
  constructor(private readonly limit: number) {}
  push(chunk: Uint8Array): void {
    if (this.size >= this.limit) {
      if (chunk.length > 0) this.truncated = true;
      return;
    }
    const room = this.limit - this.size;
    if (chunk.length > room) {
      this.chunks.push(chunk.slice(0, room));
      this.size += room;
      this.truncated = true;
    } else {
      this.chunks.push(chunk.slice());
      this.size += chunk.length;
    }
  }
  text(): string {
    return new TextDecoder('utf-8', { fatal: false }).decode(Buffer.concat(this.chunks));
  }
}

export const FILE_ERRORS: Record<string, [code: 'FILE_CHANGED' | 'UNSUPPORTED_CONFIGURATION' | 'INVALID_REQUEST', msg: string]> = {
  CHANGED: ['FILE_CHANGED', 'the file changed after it was reviewed; nothing was written'],
  EXISTS: ['FILE_CHANGED', 'the file exists although it was approved as a new file; nothing was written'],
  NOTREGULAR: ['INVALID_REQUEST', 'the path is a symlink or not a regular file; nothing was written'],
  NODIR: ['INVALID_REQUEST', 'the parent directory does not exist or is a symlink; nothing was written'],
  UNSAFEDIR: ['INVALID_REQUEST', 'the parent directory is writable by a non-root user, so the file could be swapped; nothing was written'],
  NOTOOLS: ['UNSUPPORTED_CONFIGURATION', 'the host lacks stat, sha256sum or mktemp; nothing was written'],
};

/**
 * Splits stderr at the wrapper's markers. Everything before `START` belongs to the wrapper and is never
 * returned to an agent; everything after it is the command's own stderr.
 */
class MarkerStream {
  private buf = '';
  private pre = '';
  readonly markers: string[] = [];
  started = false;
  finalStatus: { type: 'DONE' | 'KILLED'; code: number } | null = null;
  private readonly prefix: string;
  private readonly decoder = new TextDecoder('utf-8', { fatal: false });

  constructor(
    nonce: string,
    private readonly post: Capture,
    private readonly onMarker: (m: string) => void,
  ) {
    this.prefix = `SUFOX:${nonce}:`;
  }

  /** Diagnostics printed before the command started (only produced when no secret was involved). */
  preText(): string {
    return this.pre.slice(0, 2000);
  }

  feed(chunk: Uint8Array): void {
    this.buf += this.decoder.decode(chunk, { stream: true });
    for (;;) {
      const nl = this.buf.indexOf('\n');
      if (nl < 0) break;
      const line = this.buf.slice(0, nl);
      this.buf = this.buf.slice(nl + 1);
      this.line(line, true);
    }
    // Command output without a trailing newline must not wait for one, but a marker split across chunks
    // must not be emitted as output either: hold back only what could still become a marker.
    if (this.started && this.buf.length > 0 && !this.prefix.startsWith(this.buf) && !this.buf.startsWith(this.prefix)) {
      this.emit(this.buf);
      this.buf = '';
    }
  }

  end(): void {
    if (this.buf.length > 0) this.line(this.buf, false);
    this.buf = '';
  }

  private pendingNewline = false;

  private emit(text: string): void {
    if (this.pendingNewline) {
      this.post.push(new TextEncoder().encode('\n'));
      this.pendingNewline = false;
    }
    this.post.push(new TextEncoder().encode(text));
  }

  private line(line: string, hadNewline: boolean): void {
    if (line.startsWith(this.prefix)) {
      const marker = line.slice(this.prefix.length).trim();
      // The wrapper prints "\n" before each marker so it starts a line; that newline is not output.
      this.pendingNewline = false;
      this.markers.push(marker);
      if (marker === 'START') this.started = true;
      const fin = /^(DONE|KILLED):(\d{1,3})$/.exec(marker);
      if (fin && this.started) this.finalStatus = { type: fin[1] as 'DONE' | 'KILLED', code: Number(fin[2]) };
      this.onMarker(marker);
      return;
    }
    if (!this.started) {
      if (this.pre.length < 4000) this.pre += `${line}\n`;
      return;
    }
    // A final status is only final if nothing but markers follow it.
    this.finalStatus = null;
    this.emit(line);
    if (hadNewline) this.pendingNewline = true;
  }

  /** Call once at the end: output that ended with a newline keeps it, the marker's own newline is dropped. */
  flushTrailingNewline(markerFollowed: boolean): void {
    if (this.pendingNewline && !markerFollowed) {
      this.post.push(new TextEncoder().encode('\n'));
    }
    this.pendingNewline = false;
  }
}

export async function runOnTarget(target: SshTarget, op: Operation, ctx: RunContext): Promise<Outcome> {
  const started = Date.now();
  const elapsed = () => Date.now() - started;
  const nonce = op.type === 'remote' ? op.nonce : crypto.randomUUID().replaceAll('-', '');
  const command = remoteCommand(op, nonce, ctx.sudoPath);
  if (Buffer.byteLength(command) > 120 * 1024) {
    return {
      kind: 'not_started',
      error: new SufoxError('INVALID_REQUEST', 'command line is too long'),
      passwordSent: false,
      durationMs: elapsed(),
    };
  }
  if (ctx.signal?.aborted) {
    return {
      kind: 'not_started',
      error: new SufoxError('CANCELLED', 'cancelled before execution'),
      passwordSent: false,
      durationMs: elapsed(),
    };
  }

  const prepared = ctx.prepare ? ctx.prepare(target) : prepareSsh(target, { runtimeDir: ctx.runtimeDir, authSock: ctx.authSock, baseEnv: ctx.baseEnv });

  const out = new Capture(ctx.maxOutputBytes);
  const err = new Capture(ctx.maxOutputBytes);
  let passwordSent = false;
  let secretText: string | null = null;
  let secretError: SufoxError | null = null;
  let stdinClosed = false;
  let stopRequested: 'cancel' | 'timeout' | null = null;
  let handshakeTimedOut = false;
  let killedLocally = false;

  const proc = Bun.spawn([ctx.sshBinary, ...prepared.args, command], {
    stdin: 'pipe',
    stdout: 'pipe',
    stderr: 'pipe',
    env: prepared.env,
  });

  const closeStdin = () => {
    if (stdinClosed) return;
    stdinClosed = true;
    try {
      void proc.stdin.end();
    } catch {
      // already gone
    }
  };
  const writeStdin = (bytes: Uint8Array) => {
    if (stdinClosed) return;
    try {
      proc.stdin.write(bytes);
      void proc.stdin.flush();
    } catch {
      // the remote side is gone; the exit path reports it
    }
  };
  const killLocal = () => {
    killedLocally = true;
    try {
      proc.kill('SIGKILL');
    } catch {
      // already exited
    }
  };

  let handshakeTimer: ReturnType<typeof setTimeout> | null = setTimeout(() => {
    handshakeTimedOut = true;
    killLocal();
  }, ctx.handshakeTimeoutMs ?? 45_000);
  const clearHandshake = () => {
    if (handshakeTimer) clearTimeout(handshakeTimer);
    handshakeTimer = null;
  };
  let runTimer: ReturnType<typeof setTimeout> | null = null;
  let graceTimer: ReturnType<typeof setTimeout> | null = null;

  const requestStop = (why: 'cancel' | 'timeout') => {
    if (stopRequested) return;
    stopRequested = why;
    if (markers.started && (op.type === 'sudo' || op.type === 'exec' || op.type === 'remote') && !stdinClosed) {
      writeStdin(new TextEncoder().encode(`K${nonce}\n`));
      graceTimer = setTimeout(killLocal, ctx.stopGraceMs ?? 4000);
    } else {
      killLocal();
    }
  };

  const onMarker = (marker: string) => {
    if (marker === 'READY') {
      // The nonce is visible in the host's process list, so the approved command could print a marker of
      // its own. The wrapper asks for the password as its very first marker and before anything runs;
      // a READY at any other point is not the wrapper's and releases nothing.
      if (markers.started) return;
      if (markers.markers.length !== 1 || passwordSent || !ctx.secret || op.type === 'exec') {
        // Nothing to give: let the wrapper see end of input and stop.
        closeStdin();
        return;
      }
      passwordSent = true;
      ctx
        .secret()
        .then((bytes) => {
          try {
            if (bytes.includes(0x0a) || bytes.includes(0x0d) || bytes.includes(0)) {
              secretError = new SufoxError('UNSUPPORTED_CONFIGURATION', 'passwords containing line breaks cannot be used');
              closeStdin();
              return;
            }
            secretText = new TextDecoder().decode(bytes);
            const line = new Uint8Array(bytes.length + 1);
            line.set(bytes);
            line[bytes.length] = 0x0a;
            writeStdin(line);
            line.fill(0);
          } finally {
            bytes.fill(0);
          }
        })
        .catch((e: unknown) => {
          passwordSent = false;
          secretError = e instanceof SufoxError ? e : new SufoxError('VAULT_UNAVAILABLE', 'the credential could not be read');
          closeStdin();
        });
      return;
    }
    if (marker === 'START') {
      clearHandshake();
      runTimer = setTimeout(() => requestStop('timeout'), ctx.timeoutMs);
      if (op.type === 'file') {
        writeStdin(op.content);
        closeStdin();
      }
      if (ctx.signal?.aborted) requestStop('cancel');
    }
  };

  const markers = new MarkerStream(nonce, err, onMarker);
  const onAbort = () => requestStop('cancel');
  ctx.signal?.addEventListener('abort', onAbort, { once: true });

  if (op.type === 'remote') writeStdin(op.grantLine);

  const pumpOut = (async () => {
    for await (const chunk of proc.stdout as ReadableStream<Uint8Array>) out.push(chunk);
  })();
  const pumpErr = (async () => {
    for await (const chunk of proc.stderr as ReadableStream<Uint8Array>) markers.feed(chunk);
    markers.end();
  })();

  let exitCode: number;
  try {
    exitCode = await proc.exited;
    await Promise.allSettled([pumpOut, pumpErr]);
  } finally {
    clearHandshake();
    if (runTimer) clearTimeout(runTimer);
    if (graceTimer) clearTimeout(graceTimer);
    ctx.signal?.removeEventListener('abort', onAbort);
    closeStdin();
    prepared.cleanup();
  }
  markers.flushTrailingNewline(markers.finalStatus !== null);

  const scrub = (text: string) => {
    let t = text.split(nonce).join('');
    if (secretText) t = scrubSecret(t, secretText);
    return t;
  };
  const stdout = scrub(out.text());
  const stderr = scrub(err.text());
  secretText = null;
  const truncated = out.truncated || err.truncated;
  const has = (m: string) => markers.markers.includes(m);
  const durationMs = elapsed();
  const notStarted = (error: SufoxError): NotStartedOutcome => ({
    kind: 'not_started',
    error,
    passwordSent,
    durationMs,
  });

  if (!markers.started) {
    if (secretError) return notStarted(secretError);
    if (has('TESTOK')) {
      return {
        kind: 'completed',
        exitCode: 0,
        stdout: '',
        stderr: '',
        truncated: false,
        durationMs,
        passwordSent,
        flags: markers.markers.filter((m) => m === 'TSGLOBAL' || m === 'NOAUTH'),
      };
    }
    if (has('AUTHFAIL')) {
      return notStarted(new SufoxError('AUTH_FAILED', 'sudo rejected the stored password. Nothing was executed. Update the credential in the Sufox UI; it will not be retried automatically.'));
    }
    if (has('NOTALLOWED')) {
      return notStarted(new SufoxError('SUDO_NOT_PERMITTED', 'the sudo policy on the host does not allow this command for this user'));
    }
    if (has('NOCACHE')) {
      return notStarted(
        new SufoxError('UNSUPPORTED_CONFIGURATION', 'sudo on this host does not keep credentials between calls (timestamp_timeout=0), so the password cannot be kept away from the command'),
      );
    }
    if (has('PRECHECK')) {
      const diag = markers.preText().toLowerCase();
      const tty = diag.includes('tty') || diag.includes('terminal');
      return notStarted(
        new SufoxError(
          'UNSUPPORTED_CONFIGURATION',
          tty ? 'sudo on this host requires a terminal (requiretty); Sufox runs commands without one' : 'sudo on this host answered in a way Sufox does not support; no password was sent',
          { sudo: markers.preText().trim().slice(0, 300) },
        ),
      );
    }
    const reject = markers.markers.find((m) => m.startsWith('REJECT:'));
    if (reject) {
      return notStarted(
        new SufoxError('GRANT_REJECTED', 'the server refused the grant; nothing was executed', {
          reason: reject.slice(7).slice(0, 60),
        }),
      );
    }
    if (has('NOPRINTF')) {
      return notStarted(new SufoxError('UNSUPPORTED_CONFIGURATION', '/bin/sh on this host has no builtin printf; unsupported shell'));
    }
    if (has('NOSUDO')) return notStarted(new SufoxError('UNSUPPORTED_CONFIGURATION', 'sudo was not found on the host'));
    if (has('NOINPUT')) {
      return notStarted(new SufoxError('CREDENTIAL_MISSING', 'the host asked for a sudo password and none is configured for it'));
    }
    if (stopRequested === 'cancel') return notStarted(new SufoxError('CANCELLED', 'cancelled before execution'));
    if (handshakeTimedOut) {
      return notStarted(new SufoxError('SSH_FAILED', 'the host did not answer in time; nothing was executed'));
    }
    if (exitCode === 255) return notStarted(classifySshFailure(markers.preText()));
    return notStarted(new SufoxError('UNSUPPORTED_CONFIGURATION', 'the host did not run the Sufox wrapper as expected (login shell or startup files interfere); nothing was executed'));
  }

  // The command was started.
  const fin = markers.finalStatus;
  const fileMarker = markers.markers.find((m) => m.startsWith('FILE:'))?.slice(5);
  if (op.type === 'file' && fileMarker && fileMarker !== 'OK') {
    const known = FILE_ERRORS[fileMarker];
    return notStarted(known ? new SufoxError(known[0], known[1]) : new SufoxError('INTERNAL', `the file could not be written (${fileMarker}); the original is unchanged`));
  }
  if (fin) {
    const completed: CompletedOutcome = {
      kind: 'completed',
      exitCode: fin.code,
      stdout,
      stderr,
      truncated,
      durationMs,
      passwordSent,
      flags: [],
    };
    if (fin.type === 'KILLED' && stopRequested) completed.stopped = stopRequested;
    return completed;
  }
  const unknown = (message: string): UnknownOutcome => {
    const o: UnknownOutcome = {
      kind: 'unknown',
      error: new SufoxError('EXECUTION_UNKNOWN', message),
      stdout,
      stderr,
      truncated,
      passwordSent,
      durationMs,
    };
    if (stopRequested) o.stopRequested = stopRequested;
    return o;
  };
  if (stopRequested) {
    return unknown(
      stopRequested === 'timeout'
        ? 'the command exceeded its time limit; a stop was requested but the host did not confirm it. It may still be running.'
        : 'a stop was requested but the host did not confirm it. The command may still be running.',
    );
  }
  if (exitCode !== 255 && !killedLocally) {
    // The wrapper ended without its final marker (e.g. killed on the host). The status is the shell's.
    return { kind: 'completed', exitCode, stdout, stderr, truncated, durationMs, passwordSent, flags: [] };
  }
  return unknown('the connection was lost after the command started. It may have completed, failed or still be running; it was not retried.');
}

export { REDACTED };
