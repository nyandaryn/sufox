/** Shapes of what the broker's admin channel returns (see packages/core/src/broker.ts). */
export type Environment = 'development' | 'staging' | 'production' | 'other';
export type AccessMode = 'password' | 'restricted' | 'remote';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type ExecPolicy = 'approve' | 'allow' | 'deny';

export interface ErrorBody {
  code: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface ClientIdentity {
  status: 'observed' | 'self-reported' | 'unverified';
  displayName: string;
  claimedName: string | null;
  clientKind: 'cli' | 'mcp' | 'other';
  process: { pid: number; exe: string | null; comm: string | null } | null;
  ancestry: { pid: number; exe: string | null; comm: string | null }[];
}

export interface RequestView {
  requestId: string;
  batchId: string | null;
  batchIndex: number | null;
  kind: 'exec' | 'sudo' | 'file_write';
  status: string;
  approved: boolean;
  host: string;
  runAs: string | null;
  command: string | null;
  args: string[];
  path: string | null;
  reason: string | null;
  risk: { level: RiskLevel; reasons: string[] };
  createdAt: string;
  deadline: string;
  exitCode?: number | null;
  stdout?: string;
  stderr?: string;
  truncated?: boolean;
  durationMs?: number;
  error?: ErrorBody;
  permissionId?: string | null;
}

export interface AdminRequest extends RequestView {
  specDigest: string;
  display: string;
  session: { id: string; label: string; identity: ClientIdentity; alive: boolean };
  hostDetail: { alias: string; hostname: string; port: number; sshUser: string; environment: Environment; mode: AccessMode; hostKeyFingerprint: string };
  requiresTypedConfirmation: boolean;
  requiresOsAuth: boolean;
  permissionAllowed: boolean;
  timeoutMs: number;
  file: { path: string; bytes: number; mode: string; backup: boolean; content: string | null } | null;
  decision: { by: string; channel?: string; osAuth?: boolean; note?: string } | null;
}

export interface AdminBatch {
  batch: { batchId: string; host: string; status: string; stopOnFailure: boolean };
  digest: string;
  reason: string | null;
  items: AdminRequest[];
}

export interface HostKey {
  type: string;
  key: string;
  fingerprint: string;
}

export interface Probe {
  quotingOk: boolean;
  printfBuiltin: boolean;
  remoteUid: number | null;
  remoteUser: string | null;
  os: string | null;
  sudoPath: string | null;
  sudoRootOwned: boolean;
  sudoVersion: string | null;
  sudoAuth: 'none' | 'password' | 'tty' | 'denied' | 'other' | null;
  problems: string[];
  warnings: string[];
  probedAt: string;
}

export interface AdminHost {
  id: string;
  kind: 'ssh' | 'local';
  alias: string;
  hostname: string;
  port: number;
  sshUser: string;
  hostKeys: HostKey[];
  identityFiles: string[];
  identityAgent: string;
  environment: Environment;
  mode: AccessMode;
  enabled: boolean;
  verifiedAt: string | null;
  credential: { ref: string | null; provider: string | null; state: 'none' | 'untested' | 'ok' | 'suspect'; label: string | null };
  sudoPath: string | null;
  probe: Probe | null;
  execPolicy: ExecPolicy;
  allowInterpreters: boolean;
  restrictedActions: string[][] | null;
  remote: { audience: string; gatePath: string } | null;
  sourceAlias: string | null;
  bound: boolean | null;
  setUp: boolean | null;
  arx: { itemId: string; missing: boolean } | null;
}

export interface ArxSyncView {
  enabled: boolean;
  ready: boolean;
  running: boolean;
  at: string | null;
  error: string | null;
  servers: number;
  notes: { itemId: string; name: string; tone: 'info' | 'warn' | 'danger'; text: string }[];
  ignored: { itemId: string; name: string }[];
}

export interface Inspection {
  effective: {
    alias: string;
    hostname: string;
    port: number;
    user: string;
    identityFiles: string[];
    certificateFiles: string[];
    identityAgent: string;
    features: { option: string; value: string; class: 'supported' | 'ignored' | 'unsupported'; note: string }[];
    supported: boolean;
  } | null;
  hostname: string;
  port: number;
  keys: (HostKey & { known: 'match' | 'conflict' | 'unknown' })[];
  scanError: string | null;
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

export interface VaultStatus {
  id: string;
  label: string;
  available: boolean;
  locked: boolean;
  configured: boolean;
  detail: string | null;
  protection: string;
}

export interface Settings {
  approvalTimeoutSec: number;
  commandTimeoutSec: number;
  osAuth: 'never' | 'critical' | 'production' | 'always';
  permissions: Record<Environment, boolean>;
  managedVault: 'keychain' | 'file';
  auditRetentionDays: number;
  notifications: boolean;
  fileVaultAutoLockMinutes: number;
  arx: { serverUrl: string; email: string } | null;
  arxSync: { enabled: boolean; environment: Environment; identityFile: string | null };
}

export interface AppState {
  status: BrokerStatus;
  settings: Settings;
  vaults: VaultStatus[];
}

export interface ArgConstraint {
  eq?: string;
  oneOf?: string[];
  pattern?: string;
}

export interface Permission {
  id: string;
  sessionId: string;
  sessionLabel: string;
  host: string;
  kind: 'exec' | 'sudo' | 'file_write';
  runAs: string | null;
  argv: ArgConstraint[];
  createdAt: string;
  expiresAt: string;
  usageLimit: number | null;
  usedCount: number;
  revokedAt: string | null;
  active: boolean;
}

export interface SessionInfo {
  id: string;
  label: string;
  identity: ClientIdentity;
  alive: boolean;
  lastSeenAt: string;
}

export interface AuditEvent {
  id: number;
  ts: string;
  type: string;
  requestId: string | null;
  sessionId: string | null;
  hostAlias: string | null;
  details: Record<string, unknown>;
}

export interface DoctorReport {
  version: string;
  ok: boolean;
  items: { id: string; status: 'ok' | 'warn' | 'fail' | 'info'; title: string; detail: string }[];
}

export interface ArxItem {
  id: string;
  type: string;
  name: string;
  username: string;
  uris: string[];
  hasPassword: boolean;
  fields: string[];
}

export type View = 'requests' | 'servers' | 'activity' | 'permissions' | 'settings';
