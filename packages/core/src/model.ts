/** Stored records and their mapping to SQLite rows. */
import type { Database } from 'bun:sqlite';
import type { ProbeResult } from '@sufox/executor';
import type { AccessMode, ArgConstraint, ClientIdentity, Environment, ErrorBody, ExecPolicy, ExecutionSpec, HostIdentitySnapshot, RequestKind, RequestStatus, RiskAssessment } from '@sufox/shared';
import { identityFingerprint, type PinnedHostKey, type SshTarget } from '@sufox/ssh';

export type CredentialState = 'none' | 'untested' | 'ok' | 'suspect';

export interface RemoteConfig {
  /** Name the server-side gate answers to; grants for another audience are refused there. */
  audience: string;
  /** Absolute path of `sufox-remote` on the host. */
  gatePath: string;
}

export interface HostRecord {
  id: string;
  /** `ssh`: a server reached over SSH. `local`: this computer; commands run here, without SSH. */
  kind: 'ssh' | 'local';
  alias: string;
  hostname: string;
  port: number;
  sshUser: string;
  hostKeys: PinnedHostKey[];
  identityFiles: string[];
  certificateFiles: string[];
  /** `env`: the broker's own agent socket; `none`; or an absolute socket path from the verified snapshot. */
  identityAgent: string;
  environment: Environment;
  mode: AccessMode;
  enabled: boolean;
  verifiedAt: string | null;
  credentialRef: string | null;
  credentialState: CredentialState;
  sudoPath: string | null;
  probe: ProbeResult | null;
  execPolicy: ExecPolicy;
  allowInterpreters: boolean;
  restrictedActions: string[][] | null;
  remote: RemoteConfig | null;
  sourceAlias: string | null;
  /** Set when the host is kept in step with a "server" item in Arx. */
  arx: ArxLink | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * What a host took from its Arx item the last time Sufox applied it. A later difference between the item
 * and this record is a change made in Arx; a difference between the host and this record is a change the
 * owner made in Sufox, which the sync leaves alone.
 */
export interface ArxLink {
  itemId: string;
  host: string;
  port: number;
  username: string;
  environment: string | null;
  /** The item is no longer in Arx (deleted or in the trash). */
  missing: boolean;
  /** The sync disabled the host when the item went away, and enables it again if the item comes back. */
  disabledBySync: boolean;
}

interface HostRow {
  id: string;
  kind: string;
  alias: string;
  hostname: string;
  port: number;
  ssh_user: string;
  host_keys: string;
  identity_files: string;
  certificate_files: string;
  identity_agent: string;
  environment: string;
  mode: string;
  enabled: number;
  verified_at: string | null;
  credential_ref: string | null;
  credential_state: string;
  sudo_path: string | null;
  probe: string | null;
  exec_policy: string;
  allow_interpreters: number;
  restricted_actions: string | null;
  remote: string | null;
  source_alias: string | null;
  arx: string | null;
  created_at: string;
  updated_at: string;
}

const hostFromRow = (r: HostRow): HostRecord => ({
  id: r.id,
  kind: r.kind === 'local' ? 'local' : 'ssh',
  alias: r.alias,
  hostname: r.hostname,
  port: r.port,
  sshUser: r.ssh_user,
  hostKeys: JSON.parse(r.host_keys) as PinnedHostKey[],
  identityFiles: JSON.parse(r.identity_files) as string[],
  certificateFiles: JSON.parse(r.certificate_files) as string[],
  identityAgent: r.identity_agent,
  environment: r.environment as Environment,
  mode: r.mode as AccessMode,
  enabled: r.enabled === 1,
  verifiedAt: r.verified_at,
  credentialRef: r.credential_ref,
  credentialState: r.credential_state as CredentialState,
  sudoPath: r.sudo_path,
  probe: r.probe ? (JSON.parse(r.probe) as ProbeResult) : null,
  execPolicy: r.exec_policy as ExecPolicy,
  allowInterpreters: r.allow_interpreters === 1,
  restrictedActions: r.restricted_actions ? (JSON.parse(r.restricted_actions) as string[][]) : null,
  remote: r.remote ? (JSON.parse(r.remote) as RemoteConfig) : null,
  sourceAlias: r.source_alias,
  arx: r.arx ? (JSON.parse(r.arx) as ArxLink) : null,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
});

export class HostStore {
  constructor(private readonly db: Database) {}

  list(): HostRecord[] {
    return (this.db.query('SELECT * FROM hosts ORDER BY alias').all() as HostRow[]).map(hostFromRow);
  }

  byAlias(alias: string): HostRecord | null {
    const r = this.db.query('SELECT * FROM hosts WHERE alias = ?').get(alias) as HostRow | null;
    return r ? hostFromRow(r) : null;
  }

  byId(id: string): HostRecord | null {
    const r = this.db.query('SELECT * FROM hosts WHERE id = ?').get(id) as HostRow | null;
    return r ? hostFromRow(r) : null;
  }

  save(h: HostRecord): void {
    this.db
      .query(
        `INSERT INTO hosts (id, alias, hostname, port, ssh_user, host_keys, identity_files, certificate_files, identity_agent,
           environment, mode, enabled, verified_at, credential_ref, credential_state, sudo_path, probe, exec_policy,
           allow_interpreters, restricted_actions, remote, source_alias, arx, created_at, updated_at, kind)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET alias=excluded.alias, hostname=excluded.hostname, port=excluded.port,
           ssh_user=excluded.ssh_user, host_keys=excluded.host_keys, identity_files=excluded.identity_files,
           certificate_files=excluded.certificate_files, identity_agent=excluded.identity_agent,
           environment=excluded.environment, mode=excluded.mode, enabled=excluded.enabled,
           verified_at=excluded.verified_at, credential_ref=excluded.credential_ref,
           credential_state=excluded.credential_state, sudo_path=excluded.sudo_path, probe=excluded.probe,
           exec_policy=excluded.exec_policy, allow_interpreters=excluded.allow_interpreters,
           restricted_actions=excluded.restricted_actions, remote=excluded.remote,
           source_alias=excluded.source_alias, arx=excluded.arx, updated_at=excluded.updated_at, kind=excluded.kind`,
      )
      .run(
        h.id,
        h.alias,
        h.hostname,
        h.port,
        h.sshUser,
        JSON.stringify(h.hostKeys),
        JSON.stringify(h.identityFiles),
        JSON.stringify(h.certificateFiles),
        h.identityAgent,
        h.environment,
        h.mode,
        h.enabled ? 1 : 0,
        h.verifiedAt,
        h.credentialRef,
        h.credentialState,
        h.sudoPath,
        h.probe ? JSON.stringify(h.probe) : null,
        h.execPolicy,
        h.allowInterpreters ? 1 : 0,
        h.restrictedActions ? JSON.stringify(h.restrictedActions) : null,
        h.remote ? JSON.stringify(h.remote) : null,
        h.sourceAlias,
        h.arx ? JSON.stringify(h.arx) : null,
        h.createdAt,
        h.updatedAt,
        h.kind,
      );
  }

  delete(id: string): void {
    this.db.query('DELETE FROM hosts WHERE id = ?').run(id);
  }
}

export function hostSnapshot(h: HostRecord): HostIdentitySnapshot {
  return {
    hostId: h.id,
    alias: h.alias,
    hostname: h.hostname,
    port: h.port,
    sshUser: h.sshUser,
    hostKeyFingerprint: identityFingerprint(h.hostKeys),
    mode: h.mode,
  };
}

export function hostTarget(h: HostRecord, authSock: string | undefined): { target: SshTarget; authSock: string | undefined } {
  const agent = h.identityAgent === 'none' ? undefined : h.identityAgent === 'env' ? authSock : h.identityAgent;
  return {
    target: {
      hostId: h.id,
      hostname: h.hostname,
      port: h.port,
      user: h.sshUser,
      hostKeys: h.hostKeys,
      identityFiles: h.identityFiles,
      certificateFiles: h.certificateFiles,
      useAgent: agent !== undefined,
    },
    authSock: agent,
  };
}

export interface SessionRecord {
  id: string;
  anchorPid: number;
  anchorStart: string;
  label: string;
  identity: ClientIdentity;
  createdAt: string;
  lastSeenAt: string;
}

export class SessionStore {
  constructor(private readonly db: Database) {}

  find(anchorPid: number, anchorStart: string): SessionRecord | null {
    const r = this.db.query('SELECT * FROM sessions WHERE anchor_pid = ? AND anchor_start = ? ORDER BY created_at DESC LIMIT 1').get(anchorPid, anchorStart) as Record<string, unknown> | null;
    return r ? this.map(r) : null;
  }

  byId(id: string): SessionRecord | null {
    const r = this.db.query('SELECT * FROM sessions WHERE id = ?').get(id) as Record<string, unknown> | null;
    return r ? this.map(r) : null;
  }

  list(limit = 100): SessionRecord[] {
    return (this.db.query('SELECT * FROM sessions ORDER BY last_seen_at DESC LIMIT ?').all(limit) as Record<string, unknown>[]).map((r) => this.map(r));
  }

  private map(r: Record<string, unknown>): SessionRecord {
    return {
      id: r.id as string,
      anchorPid: r.anchor_pid as number,
      anchorStart: r.anchor_start as string,
      label: r.label as string,
      identity: JSON.parse(r.identity as string) as ClientIdentity,
      createdAt: r.created_at as string,
      lastSeenAt: r.last_seen_at as string,
    };
  }

  save(s: SessionRecord): void {
    this.db
      .query(
        `INSERT INTO sessions (id, anchor_pid, anchor_start, label, identity, created_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET label=excluded.label, identity=excluded.identity, last_seen_at=excluded.last_seen_at`,
      )
      .run(s.id, s.anchorPid, s.anchorStart, s.label, JSON.stringify(s.identity), s.createdAt, s.lastSeenAt);
  }
}

export interface Decision {
  /** `user`: a human in the trusted UI; `permission`: a standing permission; `policy`: exec allowed by host policy. */
  by: 'user' | 'permission' | 'policy';
  channel?: string;
  osAuth?: boolean;
  typedConfirmation?: boolean;
  /** For `file_write`: what the approver saw as the file's current content. */
  fileBase?: { kind: 'existing'; sha256: string } | { kind: 'new' };
  note?: string;
}

export interface RequestRecord {
  id: string;
  sessionId: string;
  batchId: string | null;
  batchIndex: number | null;
  hostId: string;
  hostAlias: string;
  kind: RequestKind;
  spec: ExecutionSpec;
  specDigest: string;
  payload: Uint8Array | null;
  reason: string | null;
  risk: RiskAssessment;
  status: RequestStatus;
  error: ErrorBody | null;
  createdAt: string;
  deadline: string;
  decidedAt: string | null;
  decision: Decision | null;
  approvedDigest: string | null;
  permissionId: string | null;
  grantConsumedAt: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  exitCode: number | null;
  durationMs: number | null;
  truncated: boolean;
}

const reqFromRow = (r: Record<string, unknown>): RequestRecord => ({
  id: r.id as string,
  sessionId: r.session_id as string,
  batchId: (r.batch_id as string | null) ?? null,
  batchIndex: (r.batch_index as number | null) ?? null,
  hostId: r.host_id as string,
  hostAlias: r.host_alias as string,
  kind: r.kind as RequestKind,
  spec: JSON.parse(r.spec as string) as ExecutionSpec,
  specDigest: r.spec_digest as string,
  payload: r.payload ? new Uint8Array(r.payload as Uint8Array) : null,
  reason: (r.reason as string | null) ?? null,
  risk: JSON.parse(r.risk as string) as RiskAssessment,
  status: r.status as RequestStatus,
  error: r.error ? (JSON.parse(r.error as string) as ErrorBody) : null,
  createdAt: r.created_at as string,
  deadline: r.deadline as string,
  decidedAt: (r.decided_at as string | null) ?? null,
  decision: r.decision ? (JSON.parse(r.decision as string) as Decision) : null,
  approvedDigest: (r.approved_digest as string | null) ?? null,
  permissionId: (r.permission_id as string | null) ?? null,
  grantConsumedAt: (r.grant_consumed_at as string | null) ?? null,
  startedAt: (r.started_at as string | null) ?? null,
  finishedAt: (r.finished_at as string | null) ?? null,
  exitCode: (r.exit_code as number | null) ?? null,
  durationMs: (r.duration_ms as number | null) ?? null,
  truncated: r.truncated === 1,
});

export class RequestStore {
  constructor(private readonly db: Database) {}

  insert(r: RequestRecord): void {
    this.db
      .query(
        `INSERT INTO requests (id, session_id, batch_id, batch_index, host_id, host_alias, kind, spec, spec_digest, payload,
           reason, risk, status, error, created_at, deadline, decided_at, decision, approved_digest, permission_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        r.id,
        r.sessionId,
        r.batchId,
        r.batchIndex,
        r.hostId,
        r.hostAlias,
        r.kind,
        JSON.stringify(r.spec),
        r.specDigest,
        r.payload,
        r.reason,
        JSON.stringify(r.risk),
        r.status,
        r.error ? JSON.stringify(r.error) : null,
        r.createdAt,
        r.deadline,
        r.decidedAt,
        r.decision ? JSON.stringify(r.decision) : null,
        r.approvedDigest,
        r.permissionId,
      );
  }

  get(id: string): RequestRecord | null {
    const r = this.db.query('SELECT * FROM requests WHERE id = ?').get(id) as Record<string, unknown> | null;
    return r ? reqFromRow(r) : null;
  }

  where(clause: string, params: (string | number | null)[], limit = 200): RequestRecord[] {
    return (this.db.query(`SELECT * FROM requests WHERE ${clause} ORDER BY created_at DESC, batch_index ASC LIMIT ${limit}`).all(...params) as Record<string, unknown>[]).map(reqFromRow);
  }

  batchItems(batchId: string): RequestRecord[] {
    return (this.db.query('SELECT * FROM requests WHERE batch_id = ? ORDER BY batch_index').all(batchId) as Record<string, unknown>[]).map(reqFromRow);
  }

  countPending(sessionId?: string): number {
    const q = sessionId
      ? this.db.query("SELECT COUNT(*) AS n FROM requests WHERE status = 'pending_approval' AND session_id = ?").get(sessionId)
      : this.db.query("SELECT COUNT(*) AS n FROM requests WHERE status = 'pending_approval'").get();
    return (q as { n: number }).n;
  }

  /**
   * Moves a request from one state to another only if it is still in the expected state. Every transition
   * of the life cycle goes through here, so two actors can never both win (spec §10.1).
   */
  transition(id: string, from: RequestStatus, to: RequestStatus, set: Record<string, string | number | null> = {}): boolean {
    const cols = Object.keys(set);
    const sql = `UPDATE requests SET status = ?${cols.map((c) => `, ${c} = ?`).join('')} WHERE id = ? AND status = ?`;
    const res = this.db.query(sql).run(to, ...cols.map((c) => set[c] as string | number | null), id, from);
    return Number(res.changes) === 1;
  }

  /** The one-time grant: `approved` becomes `executing` exactly once. */
  consumeGrant(id: string, at: string): boolean {
    const res = this.db
      .query(
        `UPDATE requests SET status = 'executing', grant_consumed_at = ?, started_at = ?
         WHERE id = ? AND status = 'approved' AND grant_consumed_at IS NULL`,
      )
      .run(at, at, id);
    return Number(res.changes) === 1;
  }

  /** After a request ends, its exact arguments and any file content are replaced by the redacted form. */
  scrub(id: string, redactedSpec: ExecutionSpec): void {
    this.db.query('UPDATE requests SET spec = ?, payload = NULL WHERE id = ?').run(JSON.stringify(redactedSpec), id);
  }
}

export interface PermissionRecord {
  id: string;
  sessionId: string;
  hostId: string;
  kind: RequestKind;
  runAs: string | null;
  argv: ArgConstraint[];
  createdAt: string;
  expiresAt: string;
  usageLimit: number | null;
  usedCount: number;
  revokedAt: string | null;
  sourceRequest: string | null;
}

const permFromRow = (r: Record<string, unknown>): PermissionRecord => ({
  id: r.id as string,
  sessionId: r.session_id as string,
  hostId: r.host_id as string,
  kind: r.kind as RequestKind,
  runAs: (r.run_as as string | null) ?? null,
  argv: JSON.parse(r.argv as string) as ArgConstraint[],
  createdAt: r.created_at as string,
  expiresAt: r.expires_at as string,
  usageLimit: (r.usage_limit as number | null) ?? null,
  usedCount: r.used_count as number,
  revokedAt: (r.revoked_at as string | null) ?? null,
  sourceRequest: (r.source_request as string | null) ?? null,
});

export class PermissionStore {
  constructor(private readonly db: Database) {}

  insert(p: PermissionRecord): void {
    this.db
      .query(
        `INSERT INTO permissions (id, session_id, host_id, kind, run_as, argv, created_at, expires_at, usage_limit, used_count, revoked_at, source_request)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(p.id, p.sessionId, p.hostId, p.kind, p.runAs, JSON.stringify(p.argv), p.createdAt, p.expiresAt, p.usageLimit, p.usedCount, p.revokedAt, p.sourceRequest);
  }

  get(id: string): PermissionRecord | null {
    const r = this.db.query('SELECT * FROM permissions WHERE id = ?').get(id) as Record<string, unknown> | null;
    return r ? permFromRow(r) : null;
  }

  list(sessionId?: string): PermissionRecord[] {
    const rows = sessionId
      ? this.db.query('SELECT * FROM permissions WHERE session_id = ? ORDER BY created_at DESC LIMIT 500').all(sessionId)
      : this.db.query('SELECT * FROM permissions ORDER BY created_at DESC LIMIT 500').all();
    return (rows as Record<string, unknown>[]).map(permFromRow);
  }

  candidates(sessionId: string, hostId: string, kind: RequestKind, now: string): PermissionRecord[] {
    return (
      this.db
        .query(
          `SELECT * FROM permissions WHERE session_id = ? AND host_id = ? AND kind = ? AND revoked_at IS NULL
             AND expires_at > ? AND (usage_limit IS NULL OR used_count < usage_limit) ORDER BY created_at`,
        )
        .all(sessionId, hostId, kind, now) as Record<string, unknown>[]
    ).map(permFromRow);
  }

  /** Counts one use, only while the permission is still valid. */
  use(id: string, now: string): boolean {
    const res = this.db
      .query(
        `UPDATE permissions SET used_count = used_count + 1
         WHERE id = ? AND revoked_at IS NULL AND expires_at > ? AND (usage_limit IS NULL OR used_count < usage_limit)`,
      )
      .run(id, now);
    return Number(res.changes) === 1;
  }

  revoke(id: string, now: string): boolean {
    return Number(this.db.query('UPDATE permissions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(now, id).changes) === 1;
  }

  revokeAll(now: string, where = '1=1', params: string[] = []): number {
    return Number(this.db.query(`UPDATE permissions SET revoked_at = ? WHERE revoked_at IS NULL AND expires_at > ? AND ${where}`).run(now, now, ...params).changes);
  }
}

export interface BatchRecord {
  id: string;
  sessionId: string;
  hostId: string;
  reason: string | null;
  stopOnFailure: boolean;
  digest: string;
  status: 'pending_approval' | 'running' | 'completed' | 'stopped' | 'denied' | 'expired' | 'cancelled';
  createdAt: string;
  deadline: string;
}

export class BatchStore {
  constructor(private readonly db: Database) {}

  insert(b: BatchRecord): void {
    this.db
      .query('INSERT INTO batches (id, session_id, host_id, reason, stop_on_failure, digest, status, created_at, deadline) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(b.id, b.sessionId, b.hostId, b.reason, b.stopOnFailure ? 1 : 0, b.digest, b.status, b.createdAt, b.deadline);
  }

  get(id: string): BatchRecord | null {
    const r = this.db.query('SELECT * FROM batches WHERE id = ?').get(id) as Record<string, unknown> | null;
    if (!r) return null;
    return {
      id: r.id as string,
      sessionId: r.session_id as string,
      hostId: r.host_id as string,
      reason: (r.reason as string | null) ?? null,
      stopOnFailure: r.stop_on_failure === 1,
      digest: r.digest as string,
      status: r.status as BatchRecord['status'],
      createdAt: r.created_at as string,
      deadline: r.deadline as string,
    };
  }

  setStatus(id: string, status: BatchRecord['status'], from?: BatchRecord['status']): boolean {
    const res = from ? this.db.query('UPDATE batches SET status = ? WHERE id = ? AND status = ?').run(status, id, from) : this.db.query('UPDATE batches SET status = ? WHERE id = ?').run(status, id);
    return Number(res.changes) === 1;
  }

  pending(): BatchRecord[] {
    return (this.db.query("SELECT id FROM batches WHERE status = 'pending_approval'").all() as { id: string }[]).map((r) => this.get(r.id)).filter((b): b is BatchRecord => b !== null);
  }
}

export type OsAuthPolicy = 'never' | 'critical' | 'production' | 'always';

export interface Settings {
  approvalTimeoutSec: number;
  commandTimeoutSec: number;
  /** When a decision must be confirmed by the operating system (password or fingerprint). */
  osAuth: OsAuthPolicy;
  /** Per environment: whether standing permissions may exist at all. */
  permissions: Record<Environment, boolean>;
  /** Where Sufox keeps secrets it creates itself (host bindings, grant signing key). */
  managedVault: 'keychain' | 'file';
  auditRetentionDays: number;
  notifications: boolean;
  fileVaultAutoLockMinutes: number;
  arx: { serverUrl: string; email: string } | null;
  /** Keeping hosts in step with the "server" items of Arx while Arx is unlocked. */
  arxSync: ArxSyncSettings;
}

export interface ArxSyncSettings {
  enabled: boolean;
  /** For a server whose item has no "environment" field. Production asks the most of an approver. */
  environment: Environment;
  /** The private key file to log in with; `null`: the SSH agent and the default keys. */
  identityFile: string | null;
}

export const DEFAULT_SETTINGS: Settings = {
  approvalTimeoutSec: 300,
  commandTimeoutSec: 120,
  osAuth: 'never',
  permissions: { development: true, staging: true, production: false, other: true },
  managedVault: 'keychain',
  auditRetentionDays: 365,
  notifications: true,
  fileVaultAutoLockMinutes: 0,
  arx: null,
  arxSync: { enabled: true, environment: 'production', identityFile: null },
};

export class SettingsStore {
  constructor(private readonly db: Database) {}

  getRaw(key: string): string | null {
    return (this.db.query('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | null)?.value ?? null;
  }

  setRaw(key: string, value: string): void {
    this.db.query('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
  }

  load(): Settings {
    const raw = this.getRaw('settings');
    if (!raw) return structuredClone(DEFAULT_SETTINGS);
    try {
      const parsed = JSON.parse(raw) as Partial<Settings>;
      return {
        ...structuredClone(DEFAULT_SETTINGS),
        ...parsed,
        permissions: { ...DEFAULT_SETTINGS.permissions, ...(parsed.permissions ?? {}) },
        arxSync: { ...DEFAULT_SETTINGS.arxSync, ...(parsed.arxSync ?? {}) },
      };
    } catch {
      return structuredClone(DEFAULT_SETTINGS);
    }
  }

  save(s: Settings): void {
    this.setRaw('settings', JSON.stringify(s));
  }
}
