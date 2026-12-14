/**
 * Unprivileged probe of a host: run before a host is marked verified and whenever a human asks.
 * It sends no secret and never calls sudo with a command; it answers "can Sufox talk to this host
 * safely at all" and records what the privileged path will rely on.
 */
import { SufoxError } from '@sufox/shared';
import { classifySshFailure, type PreparedSsh, prepareSsh, QUOTING_PROBE_ARGS, type SshTarget, shQuote } from '@sufox/ssh';
import { PROBE_SCRIPT } from './wrappers.ts';

export interface ProbeResult {
  /** Arguments survive the login shell byte for byte. */
  quotingOk: boolean;
  printfBuiltin: boolean;
  remoteUid: number | null;
  remoteUser: string | null;
  os: string | null;
  sudoPath: string | null;
  sudoRootOwned: boolean;
  sudoVersion: string | null;
  /** What `sudo -n -v` says for this user right now. */
  sudoAuth: 'none' | 'password' | 'tty' | 'denied' | 'other' | null;
  /** Reasons the privileged path cannot work on this host. Empty means supported. */
  problems: string[];
  warnings: string[];
  probedAt: string;
}

export interface ProbeContext {
  sshBinary: string;
  runtimeDir: string;
  baseEnv: Record<string, string>;
  authSock?: string | undefined;
  timeoutMs?: number;
  prepare?: (target: SshTarget) => PreparedSsh;
}

export async function probeHost(target: SshTarget, ctx: ProbeContext): Promise<ProbeResult> {
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const command = `/bin/sh -c ${shQuote(PROBE_SCRIPT)} sufox ${[nonce, ...QUOTING_PROBE_ARGS].map(shQuote).join(' ')}`;
  const prepared = ctx.prepare ? ctx.prepare(target) : prepareSsh(target, { runtimeDir: ctx.runtimeDir, authSock: ctx.authSock, baseEnv: ctx.baseEnv });
  let stdout: Buffer;
  let stderr: string;
  let code: number;
  try {
    const proc = Bun.spawn([ctx.sshBinary, ...prepared.args, command], {
      stdin: 'ignore',
      stdout: 'pipe',
      stderr: 'pipe',
      env: prepared.env,
    });
    const timer = setTimeout(() => proc.kill('SIGKILL'), ctx.timeoutMs ?? 30_000);
    const [o, e, c] = await Promise.all([new Response(proc.stdout).arrayBuffer(), new Response(proc.stderr).text(), proc.exited]);
    clearTimeout(timer);
    stdout = Buffer.from(o);
    stderr = e;
    code = c;
  } finally {
    prepared.cleanup();
  }
  const text = stdout.toString('utf8');
  const mark = (m: string) => `\nSUFOX:${nonce}:${m}\n`;
  const begin = text.indexOf(mark('BEGIN'));
  const end = text.indexOf(mark('END'));
  if (begin < 0 || end < 0) {
    if (code === 255) throw classifySshFailure(stderr);
    throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'the host did not run the probe (no POSIX /bin/sh, or the login shell rewrites the command)');
  }
  const argsEnd = text.indexOf(mark('ARGS'), begin);
  const body = text.slice(begin + mark('BEGIN').length, argsEnd < 0 ? end : argsEnd);
  const got = body.split(mark('SEP'));
  // Every argument is followed by a separator, so the split leaves one empty tail.
  const tail = got.pop();
  const quotingOk = argsEnd >= 0 && tail === '' && got.length === QUOTING_PROBE_ARGS.length && got.every((g, i) => g === QUOTING_PROBE_ARGS[i]);

  const facts = new Map<string, string>();
  const re = new RegExp(`^SUFOX:${nonce}:([A-Z]+):(.*)$`, 'gm');
  for (const m of text.slice(argsEnd < 0 ? begin : argsEnd).matchAll(re)) facts.set(m[1] as string, (m[2] as string).trim());

  const sudoPath = facts.get('SUDO') || null;
  const owner = facts.get('SUDOOWNER') ?? '';
  const [ownerUid, ownerMode] = owner.split(' ');
  const sudoRootOwned = ownerUid === '0' && !!ownerMode && !/[2367]$|[2367].$/.test(ownerMode);
  const uidText = facts.get('UID');
  const sudoAuth = (facts.get('SUDOAUTH') as ProbeResult['sudoAuth']) ?? null;
  const result: ProbeResult = {
    quotingOk,
    printfBuiltin: facts.get('PRINTF') === 'builtin',
    remoteUid: uidText && /^\d+$/.test(uidText) ? Number(uidText) : null,
    remoteUser: facts.get('USER') || null,
    os: facts.get('OS') || null,
    sudoPath,
    sudoRootOwned,
    sudoVersion: facts.get('SUDOVER')?.slice(0, 80) || null,
    sudoAuth,
    problems: [],
    warnings: [],
    probedAt: new Date().toISOString(),
  };
  if (!quotingOk) result.problems.push('The login shell changes arguments in transit (not a POSIX shell). Commands cannot be sent safely.');
  if (result.os && result.os !== 'Linux') result.problems.push(`Target OS is ${result.os}; only Linux targets are supported.`);
  if (!result.printfBuiltin) result.problems.push('/bin/sh has no builtin printf: the password would appear in a process argument list.');
  if (!sudoPath) result.problems.push('sudo was not found in a system directory.');
  else if (!sudoRootOwned) result.problems.push(`${sudoPath} is not owned by root or is writable by others.`);
  if (sudoAuth === 'tty') result.problems.push('sudo requires a terminal (requiretty); Sufox runs without one.');
  if (sudoAuth === 'denied') result.problems.push('This user is not allowed to use sudo on the host.');
  if (sudoAuth === 'other') result.warnings.push('sudo answered in an unexpected way; privileged commands may be refused.');
  if (sudoAuth === 'none') {
    result.warnings.push(
      'sudo does not ask this user for a password (NOPASSWD or cached). Sufox never sends the stored password to such a host, but anything with SSH access as this user already has root.',
    );
  }
  if (result.remoteUid === 0) result.warnings.push('The SSH user is root: sudo adds nothing, and unprivileged exec is fully privileged.');
  return result;
}
