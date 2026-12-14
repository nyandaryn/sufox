/** What the broker needs from the outside world. The daemon wires the real things; tests wire doubles. */
import type { Operation, Outcome, ProbeResult } from '@sufox/executor';
import type { Discovery, EffectiveConfig, KnownState, PinnedHostKey } from '@sufox/ssh';
import type { HostRecord } from './model.ts';

export interface RunOptions {
  secret?: () => Promise<Uint8Array>;
  timeoutMs: number;
  maxOutputBytes: number;
  signal?: AbortSignal;
}

export interface ExecutorPort {
  run(host: HostRecord, op: Operation, opts: RunOptions): Promise<Outcome>;
  probe(host: HostRecord): Promise<ProbeResult>;
  scanKeys(hostname: string, port: number): Promise<PinnedHostKey[]>;
  knownHosts(hostname: string, port: number, keys: readonly PinnedHostKey[]): Promise<Record<string, KnownState>>;
  discover(): Discovery;
  resolve(alias: string): Promise<EffectiveConfig>;
  /** Creates an Ed25519 key pair at `path` (0600) and returns the public key line. */
  generateKey(path: string, comment: string): Promise<string>;
  /** Copies a local file into a fresh private directory on the host; returns where it landed and its SHA-256. */
  upload(host: HostRecord, localPath: string, name: string): Promise<{ dir: string; path: string; sha256: string }>;
}

/**
 * Confirmation by the operating system that a human is present: password or fingerprint through the
 * platform's own dialog. The answer comes from the OS, never from the UI process that asked.
 */
export interface OsAuthPort {
  available(): Promise<boolean>;
  verify(message: string, subjectPid: number | null): Promise<'ok' | 'denied' | 'unavailable'>;
}

/** Who is acting on the admin channel, as far as the transport could establish. */
export interface AdminContext {
  channel: string;
  pid: number | null;
  exe: string | null;
}

export type BrokerEventListener = (event: string, data: unknown) => void;
