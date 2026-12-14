/**
 * Host keys: fetching what a server presents so a human can verify it once, and the fingerprint format.
 * `ssh-keyscan` is unauthenticated by nature; its output is a proposal for the approver, never a trust
 * decision. The decision is the pin, and the pin is enforced by every later connection.
 */
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { SufoxError } from '@sufox/shared';
import type { PinnedHostKey } from './runtime.ts';

export function fingerprint(keyB64: string): string {
  const digest = createHash('sha256').update(Buffer.from(keyB64, 'base64')).digest('base64');
  return `SHA256:${digest.replace(/=+$/, '')}`;
}

/** One stable string for a set of pinned keys: what a host identity snapshot records. */
export function identityFingerprint(keys: readonly PinnedHostKey[]): string {
  return keys
    .map((k) => `${k.type} ${k.fingerprint}`)
    .sort()
    .join(', ');
}

const KEY_LINE = /^(\S+)\s+((?:ssh|ecdsa|sk)-[a-z0-9@.-]+)\s+([A-Za-z0-9+/]+=*)\s*$/;

export function parseKeyLines(text: string): PinnedHostKey[] {
  const keys: PinnedHostKey[] = [];
  const seen = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith('#') || line.trim() === '') continue;
    const m = KEY_LINE.exec(line);
    if (!m) continue;
    const type = m[2] as string;
    const key = m[3] as string;
    if (seen.has(`${type} ${key}`)) continue;
    seen.add(`${type} ${key}`);
    keys.push({ type, key, fingerprint: fingerprint(key) });
  }
  return keys;
}

export interface ScanOptions {
  keyscanBinary: string;
  env: Record<string, string>;
  timeoutSec?: number;
}

export async function scanHostKeys(hostname: string, port: number, opts: ScanOptions): Promise<PinnedHostKey[]> {
  if (!/^(?!-)[A-Za-z0-9._:%-]{1,253}$/.test(hostname)) throw new SufoxError('INVALID_REQUEST', 'invalid host name');
  const t = opts.timeoutSec ?? 8;
  const proc = Bun.spawn([opts.keyscanBinary, '-T', String(t), '-p', String(port), '-t', 'ed25519,ecdsa,rsa', '--', hostname], { stdin: 'ignore', stdout: 'pipe', stderr: 'ignore', env: opts.env });
  const timer = setTimeout(() => proc.kill('SIGKILL'), (t + 4) * 1000);
  const [stdout] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  clearTimeout(timer);
  const keys = parseKeyLines(stdout);
  if (keys.length === 0) throw new SufoxError('SSH_FAILED', 'the server did not present a host key (unreachable?)');
  const order = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa'];
  return keys.sort((a, b) => ((order.indexOf(a.type) + 99) % 99) - ((order.indexOf(b.type) + 99) % 99));
}

export type KnownState = 'match' | 'conflict' | 'unknown';

export interface KnownHostsOptions {
  keygenBinary: string;
  env: Record<string, string>;
  knownHostsFile?: string;
}

/**
 * Compares scanned keys with the user's own `known_hosts` (hashed entries included, via `ssh-keygen -F`).
 * `match` means the user's SSH client already trusted exactly this key for this address.
 */
export async function compareWithKnownHosts(hostname: string, port: number, keys: readonly PinnedHostKey[], opts: KnownHostsOptions): Promise<Map<string, KnownState>> {
  const file = opts.knownHostsFile ?? join(homedir(), '.ssh', 'known_hosts');
  const result = new Map<string, KnownState>();
  for (const k of keys) result.set(k.fingerprint, 'unknown');
  if (!existsSync(file)) return result;
  const name = port === 22 ? hostname : `[${hostname}]:${port}`;
  const proc = Bun.spawn([opts.keygenBinary, '-F', name, '-f', file], {
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'ignore',
    env: opts.env,
  });
  const [stdout] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  const known = parseKeyLines(stdout);
  for (const k of keys) {
    const sameType = known.filter((x) => x.type === k.type);
    if (sameType.some((x) => x.key === k.key)) result.set(k.fingerprint, 'match');
    else if (sameType.length > 0) result.set(k.fingerprint, 'conflict');
  }
  return result;
}
