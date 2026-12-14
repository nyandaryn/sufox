/**
 * The OpenSSH command line used whenever a secret or a grant travels.
 *
 * Nothing from `~/.ssh/config` is consulted at this point (`-F /dev/null`): the connection is built only
 * from the snapshot a human verified when the host was registered, and the host key is checked by this
 * very connection against keys pinned in a file written for this one run (spec §6.1).
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { SufoxError } from '@sufox/shared';

export interface PinnedHostKey {
  /** e.g. `ssh-ed25519` */
  type: string;
  /** base64 key blob, as in known_hosts */
  key: string;
  fingerprint: string;
}

export interface SshTarget {
  hostId: string;
  hostname: string;
  port: number;
  user: string;
  hostKeys: PinnedHostKey[];
  /** Private key files; with `useAgent` they also select which agent keys may be used. */
  identityFiles: string[];
  certificateFiles: string[];
  /** Use the agent at the broker's own SSH_AUTH_SOCK (never one named by a client). */
  useAgent: boolean;
}

const HOSTNAME = /^(?!-)[A-Za-z0-9._:%-]{1,253}$/;
const KEY_TYPE = /^[a-z0-9@.-]+$/;
const KEY_BLOB = /^[A-Za-z0-9+/]+=*$/;

export function assertTarget(t: SshTarget): void {
  if (!HOSTNAME.test(t.hostname)) throw new SufoxError('INVALID_REQUEST', 'invalid host name');
  if (!Number.isInteger(t.port) || t.port < 1 || t.port > 65535) {
    throw new SufoxError('INVALID_REQUEST', 'invalid port');
  }
  if (!/^[A-Za-z_][A-Za-z0-9_.-]*\$?$/.test(t.user)) throw new SufoxError('INVALID_REQUEST', 'invalid SSH user');
  if (t.hostKeys.length === 0) throw new SufoxError('HOST_NOT_VERIFIED', 'host has no pinned host key');
  for (const k of t.hostKeys) {
    if (!KEY_TYPE.test(k.type) || !KEY_BLOB.test(k.key)) {
      throw new SufoxError('INVALID_REQUEST', 'malformed pinned host key');
    }
  }
  for (const f of [...t.identityFiles, ...t.certificateFiles]) {
    if (!f.startsWith('/') || /[\0\n\r]/.test(f)) throw new SufoxError('INVALID_REQUEST', 'invalid identity file path');
  }
}

export function hostKeyAlias(hostId: string): string {
  return `sufox-${hostId}`;
}

export function knownHostsContent(t: SshTarget): string {
  return `${t.hostKeys.map((k) => `${hostKeyAlias(t.hostId)} ${k.type} ${k.key}`).join('\n')}\n`;
}

export interface PreparedSsh {
  args: string[];
  env: Record<string, string>;
  cleanup(): void;
}

export interface PrepareOptions {
  runtimeDir: string;
  /** The broker's own agent socket, if it has one. */
  authSock?: string | undefined;
  connectTimeoutSec?: number;
  baseEnv: Record<string, string>;
}

/** Builds the argument vector for `ssh` (everything except the binary and the remote command). */
export function prepareSsh(target: SshTarget, opts: PrepareOptions): PreparedSsh {
  assertTarget(target);
  const dir = join(opts.runtimeDir, `x-${crypto.randomUUID()}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const knownHosts = join(dir, 'known_hosts');
  writeFileSync(knownHosts, knownHostsContent(target), { mode: 0o600 });

  const o: string[] = [
    'BatchMode=yes',
    'StrictHostKeyChecking=yes',
    `UserKnownHostsFile=${knownHosts}`,
    'GlobalKnownHostsFile=/dev/null',
    `HostKeyAlias=${hostKeyAlias(target.hostId)}`,
    'CheckHostIP=no',
    'UpdateHostKeys=no',
    'VerifyHostKeyDNS=no',
    'ControlMaster=no',
    'ControlPath=none',
    'ControlPersist=no',
    'ForwardAgent=no',
    'ForwardX11=no',
    'ForwardX11Trusted=no',
    'ClearAllForwardings=yes',
    'GatewayPorts=no',
    'Tunnel=no',
    'PermitLocalCommand=no',
    'ProxyCommand=none',
    'RequestTTY=no',
    'PreferredAuthentications=publickey',
    'PasswordAuthentication=no',
    'KbdInteractiveAuthentication=no',
    'AddKeysToAgent=no',
    `ConnectTimeout=${opts.connectTimeoutSec ?? 15}`,
    'ConnectionAttempts=1',
    'ServerAliveInterval=15',
    'ServerAliveCountMax=4',
    'LogLevel=ERROR',
  ];
  const useAgent = target.useAgent && !!opts.authSock;
  o.push(`IdentityAgent=${useAgent ? opts.authSock : 'none'}`);
  // With explicit files, only those keys are offered (from the files or, if loaded there, from the agent).
  o.push(`IdentitiesOnly=${target.identityFiles.length > 0 ? 'yes' : 'no'}`);
  for (const f of target.identityFiles) o.push(`IdentityFile=${f}`);
  for (const f of target.certificateFiles) o.push(`CertificateFile=${f}`);

  const args = ['-F', '/dev/null', '-T', '-x', '-a'];
  for (const opt of o) args.push('-o', opt);
  args.push('-p', String(target.port), '-l', target.user, '--', target.hostname);

  const env = { ...opts.baseEnv };
  if (useAgent && opts.authSock) env.SSH_AUTH_SOCK = opts.authSock;
  return {
    args,
    env,
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** Maps the text OpenSSH prints when it fails locally (exit 255) to an error code. */
export function classifySshFailure(stderr: string): SufoxError {
  const s = stderr.toLowerCase();
  if (
    s.includes('host key verification failed') ||
    s.includes('remote host identification has changed') ||
    s.includes('no matching host key type') ||
    (s.includes('host key') && s.includes('known'))
  ) {
    return new SufoxError('HOST_KEY_MISMATCH', 'the server did not present the pinned host key; nothing was sent. Verify the host again in the Sufox UI.');
  }
  if (s.includes('permission denied')) {
    return new SufoxError('SSH_FAILED', 'SSH authentication failed (public key not accepted)', { phase: 'auth' });
  }
  if (s.includes('could not resolve hostname')) {
    return new SufoxError('SSH_FAILED', 'host name could not be resolved', { phase: 'connect' });
  }
  if (s.includes('connection refused')) return new SufoxError('SSH_FAILED', 'connection refused', { phase: 'connect' });
  if (s.includes('timed out') || s.includes('timeout')) {
    return new SufoxError('SSH_FAILED', 'connection timed out', { phase: 'connect' });
  }
  if (s.includes('no route to host') || s.includes('network is unreachable')) {
    return new SufoxError('SSH_FAILED', 'host unreachable', { phase: 'connect' });
  }
  return new SufoxError('SSH_FAILED', 'SSH connection failed', { phase: 'connect' });
}
