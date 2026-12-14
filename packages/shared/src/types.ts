/** Domain types shared by every component. Nothing here ever carries a secret. */
import type { ErrorBody } from './errors.ts';

export const REQUEST_STATUSES = ['received', 'rejected', 'pending_approval', 'denied', 'expired', 'cancelled', 'approved', 'executing', 'succeeded', 'failed', 'unknown'] as const;
export type RequestStatus = (typeof REQUEST_STATUSES)[number];

export const TERMINAL_STATUSES: ReadonlySet<RequestStatus> = new Set(['rejected', 'denied', 'expired', 'cancelled', 'succeeded', 'failed', 'unknown']);

export function isTerminal(status: RequestStatus): boolean {
  return TERMINAL_STATUSES.has(status);
}

/** `exec` runs as the SSH user; `sudo` runs through sudo; `file_write` replaces one file as root. */
export type RequestKind = 'exec' | 'sudo' | 'file_write';

/** How a host grants privileges (spec §7.1). */
export type AccessMode = 'password' | 'restricted' | 'remote';

export type Environment = 'development' | 'staging' | 'production' | 'other';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface RiskAssessment {
  level: RiskLevel;
  /** Human-readable findings, in order of importance. A hint for the approver, never a guarantee. */
  reasons: string[];
}

/** What the broker knows about who is asking. Never "verified" by a name alone (spec §3.1). */
export type IdentityStatus =
  /** A known agent binary was found in the peer's process ancestry, as reported by the kernel. */
  | 'observed'
  /** Only the client's own claim is available. */
  | 'self-reported'
  /** No usable identity at all. */
  | 'unverified';

export interface ClientIdentity {
  status: IdentityStatus;
  /** Name shown to the approver; derived by the broker when `status` is `observed`. */
  displayName: string;
  /** What the client said about itself; untrusted. */
  claimedName: string | null;
  clientKind: 'cli' | 'mcp' | 'other';
  /** Kernel-reported peer process and its ancestry, nearest first. */
  process: ProcessInfo | null;
  ancestry: ProcessInfo[];
}

export interface ProcessInfo {
  pid: number;
  exe: string | null;
  comm: string | null;
}

/** The identity of a host that a secret or a grant is bound to (spec §6.1). */
export interface HostIdentitySnapshot {
  hostId: string;
  alias: string;
  hostname: string;
  port: number;
  sshUser: string;
  hostKeyFingerprint: string;
  mode: AccessMode;
}

export interface FileWriteSpec {
  path: string;
  /** SHA-256 (hex) of the new content. The content itself travels next to the spec, not inside it. */
  contentSha256: string;
  contentBytes: number;
  /** Octal mode for a new file, e.g. "0644". An existing file keeps its mode and owner. */
  mode: string;
  backup: boolean;
}

/**
 * What the approver saw as the current content of the file when approving a `file_write`: its SHA-256, or
 * `new` when the file did not exist. Recorded with the decision; the remote step refuses to replace a file
 * whose content no longer matches (spec §11.2).
 */
export type FileBase = { kind: 'existing'; sha256: string } | { kind: 'new' };

/**
 * Everything that determines what will run. Frozen when the request is created; the approver sees it,
 * its digest is recorded with the decision, and the executor refuses anything that hashes differently.
 */
export interface ExecutionSpec {
  v: 1;
  kind: RequestKind;
  host: HostIdentitySnapshot;
  /** Target user for `sudo` and `file_write`; `null` for `exec`. */
  runAs: string | null;
  /** `argv[0]` is the command. Empty for `file_write`. */
  argv: string[];
  file: FileWriteSpec | null;
  timeoutMs: number;
  maxOutputBytes: number;
}

export interface ExecutionResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  durationMs: number;
  /** Set when a cancel was requested: whether the remote side confirmed the signal. */
  remoteTermination?: 'confirmed' | 'requested' | 'not_attempted';
}

/** A request as its owner (the agent session) may see it. */
export interface RequestView {
  requestId: string;
  batchId: string | null;
  batchIndex: number | null;
  kind: RequestKind;
  status: RequestStatus;
  approved: boolean;
  host: string;
  runAs: string | null;
  command: string | null;
  args: string[];
  path: string | null;
  reason: string | null;
  risk: RiskAssessment;
  createdAt: string;
  deadline: string;
  /** Whether a trusted UI is connected to show the approval dialog. */
  uiConnected?: boolean;
  exitCode?: number | null;
  stdout?: string;
  stderr?: string;
  truncated?: boolean;
  durationMs?: number;
  error?: ErrorBody;
  permissionId?: string | null;
}

export interface BatchView {
  batchId: string;
  host: string;
  status: 'pending_approval' | 'running' | 'completed' | 'stopped' | 'denied' | 'expired' | 'cancelled';
  stopOnFailure: boolean;
  items: RequestView[];
}

export interface HostView {
  alias: string;
  environment: Environment;
  mode: AccessMode;
  enabled: boolean;
  verified: boolean;
  /** Whether privileged requests can be served at all (a credential or a grant key is configured). */
  privilegedReady: boolean;
  execPolicy: ExecPolicy;
}

export interface HostInfoView extends HostView {
  hostname: string;
  port: number;
  sshUser: string;
  hostKeyFingerprint: string;
  allowedActions: string[][] | null;
}

/** What happens to unprivileged `exec` requests on a host. */
export type ExecPolicy = 'approve' | 'allow' | 'deny';

export interface ArgConstraint {
  /** Exactly this string. */
  eq?: string;
  /** One of these strings. */
  oneOf?: string[];
  /** A regular expression that must match the whole argument. */
  pattern?: string;
}

export interface PermissionView {
  id: string;
  sessionId: string;
  sessionLabel: string;
  host: string;
  kind: RequestKind;
  runAs: string | null;
  /** One constraint per argv position; the length must match exactly. */
  argv: ArgConstraint[];
  createdAt: string;
  expiresAt: string;
  usageLimit: number | null;
  usedCount: number;
  revokedAt: string | null;
  active: boolean;
}

export interface BrokerStatus {
  version: string;
  locked: boolean;
  lockReason: string | null;
  uiConnected: boolean;
  pendingRequests: number;
  insecureDevMode: boolean;
  platform: string;
  hardening: { nonDumpable: boolean; peerCredentials: boolean };
}

export interface VaultStatusView {
  id: string;
  label: string;
  available: boolean;
  locked: boolean;
  configured: boolean;
  detail: string | null;
  /** What this backend protects against, in one sentence, shown next to it in the UI. */
  protection: string;
}

export interface AuditEventView {
  id: number;
  ts: string;
  type: string;
  requestId: string | null;
  sessionId: string | null;
  hostAlias: string | null;
  details: Record<string, unknown>;
}
