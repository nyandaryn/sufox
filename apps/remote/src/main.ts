#!/usr/bin/env bun
/**
 * sufox-remote: the server-side gate of Sufox Remote (spec §7.1, V2).
 *
 * No sudo password exists in this mode. The gate runs as root (through one fixed sudoers rule) and runs
 * a command only for a grant that
 *   - is signed by a key listed in /etc/sufox-remote/config.json,
 *   - names this server as its audience,
 *   - is inside its validity window,
 *   - carries a nonce this server has never accepted, and
 *   - passes this server's own policy.
 * The SSH key that reaches the gate cannot do anything else: it is bound to this program by a forced
 * command, and without a valid grant the program runs nothing.
 *
 *   sufox-remote exec     entry point of the forced command; re-runs itself as root through sudo
 *   sufox-remote run      (root) read one grant from stdin, verify, execute
 *   sufox-remote check    validate the installation and print what it would accept
 */
import { spawn } from 'node:child_process';
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readdirSync, readFileSync, statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { checkCommand, matchesConstraints } from '../../../packages/core/src/policy.ts';
import { shellEscape } from '../../../packages/core/src/risk.ts';
import { VERSION } from '../../../packages/shared/src/constants.ts';
import { type Grant, type SignedGrant, verifyGrant } from '../../../packages/shared/src/grant.ts';
import { redactArgv } from '../../../packages/shared/src/text.ts';
import type { ArgConstraint } from '../../../packages/shared/src/types.ts';

const CONFIG_DIR = process.env.SUFOX_REMOTE_TEST_ROOT ? join(process.env.SUFOX_REMOTE_TEST_ROOT, 'etc') : '/etc/sufox-remote';
const STATE_DIR = process.env.SUFOX_REMOTE_TEST_ROOT ? join(process.env.SUFOX_REMOTE_TEST_ROOT, 'state') : '/var/lib/sufox-remote';
const LOG_FILE = process.env.SUFOX_REMOTE_TEST_ROOT ? join(process.env.SUFOX_REMOTE_TEST_ROOT, 'audit.log') : '/var/log/sufox-remote.log';
/** The test root only applies to an unprivileged process: as root the fixed system paths are used. */
const TESTING = !!process.env.SUFOX_REMOTE_TEST_ROOT && process.getuid?.() !== 0;
const paths = TESTING
  ? { config: join(CONFIG_DIR, 'config.json'), nonces: join(STATE_DIR, 'nonces'), log: LOG_FILE }
  : { config: '/etc/sufox-remote/config.json', nonces: '/var/lib/sufox-remote/nonces', log: '/var/log/sufox-remote.log' };

const MAX_GRANT_LIFETIME_SEC = 300;
const CLOCK_SKEW_SEC = 60;
const NONCE_KEEP_MS = 24 * 3600_000;
const CHILD_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

interface Config {
  audience: string;
  trustedKeys: Record<string, string>;
  policy: {
    runAs: string[];
    denyInterpreters: boolean;
    /** `null`: any command that is not refused otherwise. A list: only command lines matching one entry. */
    commands: ArgConstraint[][] | null;
    maxTimeoutSec: number;
  };
}

class Reject extends Error {
  constructor(readonly reason: string) {
    super(reason);
  }
}

/** A file root alone controls: owned by root, not writable by anyone else. */
function rootOnly(path: string): boolean {
  const st = statSync(path);
  if (TESTING) return true;
  return st.uid === 0 && (st.mode & 0o022) === 0;
}

function loadConfig(): Config {
  if (!existsSync(paths.config)) throw new Reject('NOCONFIG');
  if (!rootOnly(paths.config)) throw new Reject('UNSAFECONFIG');
  let raw: Partial<Config>;
  try {
    raw = JSON.parse(readFileSync(paths.config, 'utf8')) as Partial<Config>;
  } catch {
    throw new Reject('BADCONFIG');
  }
  const p = raw.policy;
  if (
    typeof raw.audience !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(raw.audience) ||
    typeof raw.trustedKeys !== 'object' ||
    raw.trustedKeys === null ||
    !p ||
    !Array.isArray(p.runAs) ||
    !p.runAs.every((u) => typeof u === 'string') ||
    typeof p.denyInterpreters !== 'boolean' ||
    !(p.commands === null || Array.isArray(p.commands)) ||
    !Number.isInteger(p.maxTimeoutSec)
  ) {
    throw new Reject('BADCONFIG');
  }
  return raw as Config;
}

function audit(entry: Record<string, unknown>): void {
  try {
    appendFileSync(paths.log, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`, { mode: 0o600 });
  } catch {
    // A full disk must not turn into a way to run without a trace: the caller treats a missing log as fatal.
    throw new Reject('NOLOG');
  }
}

/** Accepts each nonce once: creating the marker file fails if it already exists. */
function claimNonce(nonce: string): void {
  mkdirSync(paths.nonces, { recursive: true, mode: 0o700 });
  const now = Date.now();
  for (const name of readdirSync(paths.nonces)) {
    try {
      if (now - statSync(join(paths.nonces, name)).mtimeMs > NONCE_KEEP_MS) unlinkSync(join(paths.nonces, name));
    } catch {
      // raced with another gate process
    }
  }
  try {
    closeSync(openSync(join(paths.nonces, nonce), 'wx', 0o600));
  } catch {
    throw new Reject('REPLAY');
  }
}

function checkGrant(signed: SignedGrant, config: Config): Grant {
  const res = verifyGrant(signed, new Map(Object.entries(config.trustedKeys)));
  if (!res.ok) throw new Reject(res.reason);
  const g = res.grant;
  const now = Math.floor(Date.now() / 1000);
  if (g.aud !== config.audience) throw new Reject('AUDIENCE');
  if (g.exp - g.iat > MAX_GRANT_LIFETIME_SEC || g.exp <= g.iat) throw new Reject('LIFETIME');
  if (now > g.exp) throw new Reject('EXPIRED');
  if (now < g.iat - CLOCK_SKEW_SEC) throw new Reject('NOTYET');
  if (!config.policy.runAs.includes(g.runAs)) throw new Reject('RUNAS');
  if (g.timeoutSec < 1 || g.timeoutSec > config.policy.maxTimeoutSec) throw new Reject('TIMEOUT');
  try {
    checkCommand({ argv: g.argv, allowInterpreters: true, allowedActions: null });
  } catch {
    throw new Reject('COMMAND');
  }
  if (config.policy.denyInterpreters && shellEscape(g.argv)) throw new Reject('INTERPRETER');
  if (config.policy.commands && !config.policy.commands.some((c) => matchesConstraints(c, g.argv))) throw new Reject('POLICY');
  return g;
}

function readLine(maxBytes: number, timeoutMs: number): Promise<{ line: string; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const timer = setTimeout(() => finish(new Reject('NOGRANT')), timeoutMs);
    const finish = (e: Error | null, v?: { line: string; rest: Buffer }) => {
      clearTimeout(timer);
      process.stdin.off('data', onData);
      process.stdin.off('end', onEnd);
      process.stdin.pause();
      if (e) reject(e);
      else resolve(v as { line: string; rest: Buffer });
    };
    const onData = (chunk: Buffer) => {
      chunks.push(chunk);
      size += chunk.length;
      const all = Buffer.concat(chunks);
      const i = all.indexOf(0x0a);
      if (i >= 0) return finish(null, { line: all.subarray(0, i).toString('utf8'), rest: all.subarray(i + 1) });
      if (size > maxBytes) finish(new Reject('TOOLARGE'));
    };
    const onEnd = () => finish(new Reject('NOGRANT'));
    process.stdin.on('data', onData);
    process.stdin.on('end', onEnd);
    process.stdin.resume();
  });
}

function runuserPath(): string | null {
  for (const p of ['/usr/sbin/runuser', '/sbin/runuser', '/usr/bin/runuser']) if (existsSync(p)) return p;
  return null;
}

async function run(): Promise<number> {
  if (!TESTING && process.getuid?.() !== 0) {
    process.stderr.write('sufox-remote: run must be started as root (through the forced command and sudo)\n');
    return 96;
  }
  let nonceForMarkers = 'unknown';
  const marker = (m: string) => process.stderr.write(`\nSUFOX:${nonceForMarkers}:${m}\n`);
  let grant: Grant;
  let keyId = '';
  let rest: Buffer;
  try {
    const first = await readLine(128 * 1024, 15_000);
    rest = first.rest;
    let signed: SignedGrant;
    try {
      signed = JSON.parse(first.line) as SignedGrant;
    } catch {
      throw new Reject('MALFORMED');
    }
    keyId = typeof signed?.k === 'string' ? signed.k.slice(0, 32) : '';
    // The markers use the nonce the sender chose. It is only read here, not trusted: a sender that lies
    // about it only confuses itself.
    try {
      const peek = JSON.parse(Buffer.from(String(signed?.g ?? ''), 'base64url').toString('utf8')) as { nonce?: unknown };
      if (typeof peek.nonce === 'string' && /^[0-9a-f]{32}$/.test(peek.nonce)) nonceForMarkers = peek.nonce;
    } catch {
      // stays "unknown"
    }
    const config = loadConfig();
    grant = checkGrant(signed, config);
    claimNonce(grant.nonce);
    audit({ event: 'accepted', rid: grant.rid, nonce: grant.nonce, key: keyId, runAs: grant.runAs, argv: redactArgv(grant.argv).argv });
  } catch (e) {
    const reason = e instanceof Reject ? e.reason : 'INTERNAL';
    try {
      audit({ event: 'rejected', reason, key: keyId });
    } catch {
      // nothing more can be done; the rejection below still stands
    }
    marker(`REJECT:${reason}`);
    return 97;
  }

  let argv = grant.argv;
  if (grant.runAs !== 'root') {
    const runuser = runuserPath();
    if (!runuser) {
      marker('REJECT:NORUNUSER');
      return 97;
    }
    argv = [runuser, '-u', grant.runAs, '--', ...grant.argv];
  }

  marker('START');
  const child = spawn(argv[0] as string, argv.slice(1), {
    stdio: ['ignore', 'inherit', 'inherit'],
    cwd: '/',
    // Its own process group, so a stop reaches what it started as well.
    detached: true,
    env: { PATH: CHILD_PATH, HOME: grant.runAs === 'root' ? '/root' : '/', LANG: 'C', LC_ALL: 'C', USER: grant.runAs, LOGNAME: grant.runAs },
  });

  let killed = false;
  let hardKill: ReturnType<typeof setTimeout> | null = null;
  const stop = () => {
    if (killed || child.pid === undefined) return;
    killed = true;
    const signal = (s: NodeJS.Signals) => {
      try {
        process.kill(-(child.pid as number), s);
      } catch {
        try {
          child.kill(s);
        } catch {
          // already gone
        }
      }
    };
    signal('SIGTERM');
    hardKill = setTimeout(() => signal('SIGKILL'), 5000);
  };
  const timer = setTimeout(stop, grant.timeoutSec * 1000);

  // After the grant, the only thing read from the sender is the stop token.
  let control = rest.toString('utf8');
  const token = `K${grant.nonce}`;
  const onControl = (chunk: Buffer) => {
    control = (control + chunk.toString('utf8')).slice(-256);
    if (control.split('\n').some((l) => l.trim() === token)) stop();
  };
  if (control.split('\n').some((l) => l.trim() === token)) stop();
  process.stdin.on('data', onControl);
  process.stdin.on('error', () => {});
  process.stdin.resume();

  const code: number = await new Promise((resolve) => {
    child.on('error', () => resolve(127));
    child.on('exit', (c, sig) => resolve(c ?? (sig ? 128 + (sig === 'SIGKILL' ? 9 : 15) : 1)));
  });
  clearTimeout(timer);
  if (hardKill) clearTimeout(hardKill);
  process.stdin.off('data', onControl);
  process.stdin.pause();
  try {
    audit({ event: 'finished', rid: grant.rid, nonce: grant.nonce, exit: code, stopped: killed });
  } catch {
    // the command already ran; the acceptance entry exists
  }
  marker(killed ? `KILLED:${code}` : `DONE:${code}`);
  return code;
}

/** Forced-command entry: becomes root through the one sudoers rule and hands over stdin and stdout. */
async function exec(): Promise<number> {
  if (process.getuid?.() === 0 || TESTING) return run();
  const sudo = ['/usr/bin/sudo', '/bin/sudo', '/usr/local/bin/sudo'].find((p) => existsSync(p));
  if (!sudo) {
    process.stderr.write('\nSUFOX:unknown:REJECT:NOSUDO\n');
    return 97;
  }
  const child = spawn(sudo, ['-n', '--', process.execPath, 'run'], { stdio: 'inherit' });
  return new Promise((resolve) => {
    child.on('error', () => resolve(97));
    child.on('exit', (c) => resolve(c ?? 1));
  });
}

function check(): number {
  try {
    const config = loadConfig();
    const self = process.execPath;
    const lines = [
      `sufox-remote ${VERSION}`,
      `audience: ${config.audience}`,
      `trusted keys: ${Object.keys(config.trustedKeys).join(', ') || '(none: every grant is refused)'}`,
      `run as: ${config.policy.runAs.join(', ') || '(nobody)'}`,
      `interpreters and shells: ${config.policy.denyInterpreters ? 'refused' : 'ALLOWED'}`,
      `commands: ${config.policy.commands === null ? 'any (each needs a signed, single-use grant)' : `${config.policy.commands.length} allowed pattern(s)`}`,
      `longest run: ${config.policy.maxTimeoutSec}s`,
    ];
    if (!TESTING && !rootOnly(self)) lines.push(`WARNING: ${self} is not owned by root or is writable by others`);
    process.stdout.write(`${lines.join('\n')}\n`);
    return 0;
  } catch (e) {
    process.stderr.write(`sufox-remote: configuration problem: ${e instanceof Reject ? e.reason : 'INTERNAL'}\n`);
    return 78;
  }
}

async function main(): Promise<number> {
  // With a forced command, sshd runs this program with the configured arguments whatever the client asked for.
  const cmd = process.argv[2] ?? 'exec';
  if (cmd === 'exec') return exec();
  if (cmd === 'run') return run();
  if (cmd === 'check') return check();
  if (cmd === 'version' || cmd === '--version') {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  process.stderr.write('usage: sufox-remote exec | run | check | version\n');
  return 64;
}

main().then(
  (code) => process.exit(code),
  () => process.exit(70),
);
