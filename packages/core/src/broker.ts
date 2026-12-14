/**
 * The broker: the single place where requests become decisions and decisions become executions.
 *
 * Invariants kept here (spec §10.1, §16.2):
 *  - nothing privileged runs without a decision recorded for exactly the spec that runs;
 *  - a decision comes from the admin channel, from a standing permission a human created there, or (for
 *    unprivileged exec only) from a host policy a human set there. Never from the agent channel;
 *  - a grant is consumed atomically, once; nothing is retried or resumed after a restart;
 *  - an outcome that is not known is recorded as unknown.
 */

import type { Database } from 'bun:sqlite';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { Operation, Outcome, ProbeResult } from '@sufox/executor';
import {
  type AccessMode,
  type ArgConstraint,
  type AuditEventView,
  type BatchView,
  type BrokerStatus,
  batchDigest,
  type ClientIdentity,
  type CreateBatchRequest,
  type CreateCommandRequest,
  type CreateFileWriteRequest,
  canonicalJson,
  displayCommand,
  type Environment,
  type ErrorBody,
  type ExecPolicy,
  type ExecutionSpec,
  type FileBase,
  type Grant,
  generateSigningKey,
  type HostInfoView,
  type HostView,
  isTerminal,
  LIMITS,
  type PermissionView,
  plainText,
  type RequestKind,
  type RequestStatus,
  type RequestView,
  type RiskAssessment,
  redactArgv,
  redactText,
  type SigningKey,
  SufoxError,
  sha256Hex,
  signGrant,
  specDigest,
  toErrorBody,
  type VaultStatusView,
  VERSION,
} from '@sufox/shared';
import { type EffectiveConfig, identityFingerprint, type KnownState, type PinnedHostKey } from '@sufox/ssh';
import { type ArxItemSummary, type ArxServerItem, ArxVault, arxLocator, FileVault, type Vaults } from '@sufox/vault';
import { arxAlias, arxEnvironment, arxFullKeys, arxHasKeyInfo, arxVouched } from './arx-sync.ts';
import { AuditLog, type AuditQuery } from './audit.ts';
import {
  type ArxLink,
  type BatchRecord,
  BatchStore,
  type Decision,
  type HostRecord,
  HostStore,
  hostSnapshot,
  type PermissionRecord,
  PermissionStore,
  type RequestRecord,
  RequestStore,
  type SessionRecord,
  SessionStore,
  type Settings,
  SettingsStore,
} from './model.ts';
import { checkCommand, checkConstraints, checkRunAs, matchesConstraints, RateLimiter } from './policy.ts';
import type { AdminContext, BrokerEventListener, ExecutorPort, OsAuthPort } from './ports.ts';
import { assessRisk, needsTypedConfirmation, shellEscape } from './risk.ts';
import { checkRestrictedAction, remoteSetupScript, restrictedSetupScript, SERVICE_USER } from './setup.ts';

export interface BrokerDeps {
  db: Database;
  vaults: Vaults;
  executor: ExecutorPort;
  osAuth?: OsAuthPort;
  keysDir: string;
  now?: () => number;
  /** Whether the process a session is anchored to still exists. */
  isAlive?: (pid: number, startTime: string) => boolean;
  /** Called when a request waits for a human and no trusted UI is connected. */
  onNeedUi?: (reason: string) => void;
  insecureDevMode?: boolean;
  hardening?: { nonDumpable: boolean; peerCredentials: boolean };
  /** A line for the broker's log (the journal): counts and states only, never names or secrets. */
  log?: (line: string) => void;
  /** Local path of the Sufox Remote gate program for a target platform, or null if this installation has none. */
  gateBinary?: (arch: 'x64' | 'arm64', libc: 'glibc' | 'musl') => string | null;
  /** Where the owner's own SSH keys are looked for when they set a server up. Defaults to the home directory. */
  homeDir?: string;
}

/** Which login the owner lends for the one-time server setup. Never a secret: a choice and a path. */
export type SetupIdentity = { kind: 'current' } | { kind: 'own' } | { kind: 'file'; path: string };

export interface SetupOptionsView {
  mode: AccessMode;
  /** The host already logs in with Sufox's own account and key. */
  adopted: boolean;
  serviceUser: string;
  adminUser: string;
  identity: SetupIdentity;
  identities: { identity: SetupIdentity; label: string }[];
  /** A stored sudo password exists and is used when none is typed. */
  storedPassword: boolean;
  /** Sufox Remote only: the gate program is installed locally for these platforms. */
  gatePlatforms: string[];
}

export interface SetupResult {
  ok: boolean;
  stage: 'connect' | 'upload' | 'install' | 'verify' | 'done';
  message: string;
  /** What the setup script printed on the server (bounded). */
  output: string;
  host: AdminHostView;
}

interface StoredResult {
  stdout: string;
  stderr: string;
  at: number;
}

export interface AdminRequestView extends RequestView {
  specDigest: string;
  /** The command exactly as it will run, for display. */
  display: string;
  session: { id: string; label: string; identity: ClientIdentity; alive: boolean };
  hostDetail: { alias: string; hostname: string; port: number; sshUser: string; environment: Environment; mode: AccessMode; hostKeyFingerprint: string };
  requiresTypedConfirmation: boolean;
  requiresOsAuth: boolean;
  permissionAllowed: boolean;
  timeoutMs: number;
  file: { path: string; bytes: number; mode: string; backup: boolean; content: string | null } | null;
  decision: Decision | null;
}

export interface AdminHostView {
  id: string;
  kind: 'ssh' | 'local';
  alias: string;
  hostname: string;
  port: number;
  sshUser: string;
  hostKeys: PinnedHostKey[];
  identityFiles: string[];
  identityAgent: string;
  environment: Environment;
  mode: AccessMode;
  enabled: boolean;
  verifiedAt: string | null;
  credential: { ref: string | null; provider: string | null; state: string; label: string | null };
  sudoPath: string | null;
  probe: HostRecord['probe'];
  execPolicy: ExecPolicy;
  allowInterpreters: boolean;
  restrictedActions: string[][] | null;
  remote: HostRecord['remote'];
  sourceAlias: string | null;
  bound: boolean | null;
  /** Restricted and Remote modes: whether the server was set up and Sufox uses its own account there. `null` in Password mode. */
  setUp: boolean | null;
  /** Kept in step with this Arx item; `missing` once it is gone from Arx. */
  arx: { itemId: string; missing: boolean } | null;
}

export interface ArxSyncNote {
  itemId: string;
  name: string;
  tone: 'info' | 'warn' | 'danger';
  text: string;
}

export interface ArxSyncView {
  enabled: boolean;
  /** Arx is connected and unlocked, so a sync can run. */
  ready: boolean;
  running: boolean;
  /** When the last sync finished, and whether it reached Arx. */
  at: string | null;
  error: string | null;
  /** Server items seen in Arx by the last sync. */
  servers: number;
  /** What the last sync could not do by itself: the owner's part. */
  notes: ArxSyncNote[];
  /** Items whose host the owner removed: not added again until brought back. */
  ignored: { itemId: string; name: string }[];
}

export interface RegisterHostInput {
  alias: string;
  hostname: string;
  port: number;
  sshUser: string;
  identityFiles: string[];
  certificateFiles?: string[];
  identityAgent?: string;
  /** The keys the human compared and accepted. */
  hostKeys: PinnedHostKey[];
  environment: Environment;
  mode?: AccessMode;
  sourceAlias?: string | null;
}

export interface ApproveInput {
  /** The digest the UI displayed: approval of anything else is refused. */
  specDigest: string;
  /** The host alias typed by the approver, when the request requires it. */
  confirmText?: string;
  fileBase?: FileBase;
  /** Also allow this exact command for this session for a while. */
  permission?: { ttlSec: number; maxUses?: number | null };
}

const LOCKED_KEY = 'locked';
const ARX_IGNORED_KEY = 'arx-sync-ignored';
const ARX_SYNC_INTERVAL_MS = 60_000;
/** A failed attempt to check a server's key against Arx is repeated no sooner than this. */
const ARX_RETRY_MS = 10 * 60_000;
const SIGNING_KEY_LOCATOR = 'remote/signing-key';
const bindingLocator = (hostId: string) => `binding/${hostId}`;
const RESULT_TTL_MS = 30 * 60_000;

export class Broker {
  readonly hosts: HostStore;
  readonly sessions: SessionStore;
  readonly requests: RequestStore;
  readonly permissions: PermissionStore;
  readonly batches: BatchStore;
  readonly audit: AuditLog;
  private readonly settingsStore: SettingsStore;
  private settings: Settings;
  private readonly now: () => number;
  private readonly isAlive: (pid: number, startTime: string) => boolean;
  private readonly listeners = new Set<BrokerEventListener>();
  private readonly waiters = new Map<string, Set<() => void>>();
  private readonly running = new Map<string, AbortController>();
  private readonly results = new Map<string, StoredResult>();
  private readonly rate = new RateLimiter(LIMITS.requestsPerMinute, 60_000);
  private readonly denials = new Map<string, number[]>();
  private sweeper: ReturnType<typeof setInterval> | null = null;
  private arxTimer: ReturnType<typeof setInterval> | null = null;
  private arxRun: Promise<ArxSyncView> | null = null;
  private arxLast: { at: string | null; error: string | null; servers: number; notes: ArxSyncNote[] } = { at: null, error: null, servers: 0, notes: [] };
  /** Item id -> what was last tried to verify its host from Arx, and when: no key scan every minute. */
  private readonly arxAttempts = new Map<string, { sig: string; at: number }>();
  private uiConnections = 0;
  private lockReason: string | null = null;

  constructor(private readonly deps: BrokerDeps) {
    this.now = deps.now ?? Date.now;
    this.isAlive = deps.isAlive ?? (() => true);
    this.hosts = new HostStore(deps.db);
    this.sessions = new SessionStore(deps.db);
    this.requests = new RequestStore(deps.db);
    this.permissions = new PermissionStore(deps.db);
    this.batches = new BatchStore(deps.db);
    this.audit = new AuditLog(deps.db, this.now);
    this.settingsStore = new SettingsStore(deps.db);
    this.settings = this.settingsStore.load();
    this.lockReason = this.settingsStore.getRaw(LOCKED_KEY);
  }

  // ------------------------------------------------------------------------------------- lifecycle

  /** Never resumes anything: what was in flight when the broker stopped is closed with an honest state. */
  start(): void {
    const iso = this.iso();
    for (const r of this.requests.where("status = 'executing'", [])) {
      const error: ErrorBody = {
        code: 'EXECUTION_UNKNOWN',
        message: 'the broker stopped while this command was running; whether it completed is unknown. It was not retried.',
      };
      if (this.requests.transition(r.id, 'executing', 'unknown', { error: JSON.stringify(error), finished_at: iso })) {
        this.auditRequest('execution.unknown', r, { cause: 'broker restart' });
        this.scrub(r);
      }
    }
    for (const r of this.requests.where("status = 'approved'", [])) {
      const error: ErrorBody = { code: 'CANCELLED', message: 'the broker restarted before this approved command ran; ask again' };
      if (this.requests.transition(r.id, 'approved', 'cancelled', { error: JSON.stringify(error), finished_at: iso })) {
        this.auditRequest('request.cancelled', r, { cause: 'broker restart' });
        this.scrub(r);
      }
    }
    for (const r of this.requests.where("status IN ('pending_approval', 'received')", [])) {
      const error: ErrorBody = { code: 'APPROVAL_TIMEOUT', message: 'the broker restarted while this request was waiting; ask again' };
      if (this.requests.transition(r.id, r.status, 'expired', { error: JSON.stringify(error), finished_at: iso })) {
        this.auditRequest('request.expired', r, { cause: 'broker restart' });
        this.scrub(r);
      }
    }
    for (const b of this.batches.pending()) this.batches.setStatus(b.id, 'expired');
    this.deps.db.query("UPDATE batches SET status = 'stopped' WHERE status = 'running'").run();
    this.audit.purge(this.settings.auditRetentionDays);
    this.audit.append({ type: 'broker.started', details: { version: VERSION, locked: this.locked } });
    this.sweeper = setInterval(() => this.sweep(), 1000);
    this.sweeper.unref?.();
    this.arxTimer = setInterval(() => void this.syncArx('timer').catch(() => {}), ARX_SYNC_INTERVAL_MS);
    this.arxTimer.unref?.();
    const file = this.fileVault();
    if (file) file.autoLockMinutes = this.settings.fileVaultAutoLockMinutes;
  }

  stop(): void {
    if (this.sweeper) clearInterval(this.sweeper);
    this.sweeper = null;
    if (this.arxTimer) clearInterval(this.arxTimer);
    this.arxTimer = null;
    for (const ac of this.running.values()) ac.abort();
  }

  on(listener: BrokerEventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(event: string, data: unknown): void {
    for (const l of this.listeners) {
      try {
        l(event, data);
      } catch {
        // a broken listener must not affect the broker
      }
    }
  }

  uiConnected(delta: 1 | -1): void {
    this.uiConnections = Math.max(0, this.uiConnections + delta);
    this.emit('state', this.status());
  }

  private iso(): string {
    return new Date(this.now()).toISOString();
  }

  get locked(): boolean {
    return this.lockReason !== null;
  }

  status(): BrokerStatus {
    return {
      version: VERSION,
      locked: this.locked,
      lockReason: this.lockReason,
      uiConnected: this.uiConnections > 0,
      pendingRequests: this.requests.countPending(),
      insecureDevMode: this.deps.insecureDevMode === true,
      platform: process.platform,
      hardening: this.deps.hardening ?? { nonDumpable: false, peerCredentials: false },
    };
  }

  getSettings(): Settings {
    return structuredClone(this.settings);
  }

  // -------------------------------------------------------------------------------------- sessions

  /**
   * Maps a connection to a session. Sessions are anchored to a process the kernel reported (the agent, or
   * the terminal's session leader), so every `sufox` call made by one agent run lands in one session and
   * nothing a client says about itself can move it into another.
   */
  resolveSession(
    observed: {
      peer: { pid: number; exe: string | null; comm: string | null };
      chain: { pid: number; exe: string | null; comm: string | null }[];
      agent: { name: string } | null;
      anchor: { pid: number; startTime: string };
    } | null,
    hello: { kind: 'cli' | 'mcp' | 'other'; name?: string | undefined },
  ): SessionRecord {
    const iso = this.iso();
    const claimed = hello.name ? plainText(hello.name, 60) : null;
    const identity: ClientIdentity = {
      status: observed?.agent ? 'observed' : claimed ? 'self-reported' : 'unverified',
      displayName: observed?.agent?.name ?? claimed ?? 'Unverified client',
      claimedName: claimed,
      clientKind: hello.kind,
      process: observed ? { pid: observed.peer.pid, exe: observed.peer.exe, comm: observed.peer.comm } : null,
      ancestry: observed ? observed.chain.slice(0, 8).map((p) => ({ pid: p.pid, exe: p.exe, comm: p.comm })) : [],
    };
    if (observed) {
      const existing = this.sessions.find(observed.anchor.pid, observed.anchor.startTime);
      if (existing) {
        // A session keeps the strongest identity it has had: a later self-description cannot downgrade or rename it.
        const keep = existing.identity.status === 'observed' && identity.status !== 'observed';
        const next: SessionRecord = { ...existing, lastSeenAt: iso, identity: keep ? existing.identity : identity };
        this.sessions.save(next);
        return next;
      }
    }
    const session: SessionRecord = {
      id: crypto.randomUUID(),
      anchorPid: observed?.anchor.pid ?? 0,
      anchorStart: observed?.anchor.startTime ?? `none-${crypto.randomUUID()}`,
      label: observed ? `${identity.displayName} · pid ${observed.anchor.pid}` : identity.displayName,
      identity,
      createdAt: iso,
      lastSeenAt: iso,
    };
    this.sessions.save(session);
    this.audit.append({
      type: 'session.created',
      sessionId: session.id,
      details: { label: session.label, identity: identity.status, claimed, exe: identity.process?.exe ?? null },
    });
    return session;
  }

  private sessionAlive(s: SessionRecord): boolean {
    if (s.anchorPid <= 0) return false;
    return this.isAlive(s.anchorPid, s.anchorStart);
  }

  // ----------------------------------------------------------------------------------- agent: read

  private hostView(h: HostRecord): HostView {
    return {
      alias: h.alias,
      environment: h.environment,
      mode: h.mode,
      enabled: h.enabled,
      verified: h.verifiedAt !== null,
      privilegedReady: this.privilegedReady(h),
      execPolicy: h.execPolicy,
    };
  }

  private privilegedReady(h: HostRecord): boolean {
    if (!h.enabled || !h.verifiedAt) return false;
    if (h.mode === 'password') {
      if (h.credentialState === 'suspect') return false;
      return h.credentialRef !== null || h.probe?.sudoAuth === 'none';
    }
    if (h.mode === 'restricted') return (h.restrictedActions?.length ?? 0) > 0;
    return h.remote !== null;
  }

  listHosts(): HostView[] {
    return this.hosts.list().map((h) => this.hostView(h));
  }

  getHost(alias: string): HostInfoView {
    const h = this.hosts.byAlias(alias);
    if (!h) throw new SufoxError('HOST_NOT_FOUND', `no host named "${plainText(alias, 80)}" is registered in Sufox`);
    return {
      ...this.hostView(h),
      hostname: h.hostname,
      port: h.port,
      sshUser: h.sshUser,
      hostKeyFingerprint: identityFingerprint(h.hostKeys),
      allowedActions: h.mode === 'restricted' ? (h.restrictedActions ?? []) : null,
    };
  }

  private view(r: RequestRecord): RequestView {
    const v: RequestView = {
      requestId: r.id,
      batchId: r.batchId,
      batchIndex: r.batchIndex,
      kind: r.kind,
      status: r.status,
      approved: r.decision !== null && r.approvedDigest !== null,
      host: r.hostAlias,
      runAs: r.spec.runAs,
      command: r.spec.argv[0] ?? null,
      args: r.spec.argv.slice(1),
      path: r.spec.file?.path ?? null,
      reason: r.reason,
      risk: r.risk,
      createdAt: r.createdAt,
      deadline: r.deadline,
      permissionId: r.permissionId,
    };
    if (r.status === 'pending_approval') v.uiConnected = this.uiConnections > 0;
    if (r.error) v.error = r.error;
    if (isTerminal(r.status)) {
      v.exitCode = r.exitCode;
      if (r.durationMs !== null) v.durationMs = r.durationMs;
      const res = this.results.get(r.id);
      if (res) {
        v.stdout = res.stdout;
        v.stderr = res.stderr;
        v.truncated = r.truncated;
      } else if (r.exitCode !== null) {
        // Output is kept in memory only (never in the database) and for a limited time.
        v.stdout = '';
        v.stderr = '';
        v.truncated = true;
      }
    }
    return v;
  }

  private own(session: SessionRecord, id: string): RequestRecord {
    const r = this.requests.get(id);
    // Another session's request looks exactly like one that does not exist.
    if (!r || r.sessionId !== session.id) throw new SufoxError('NOT_FOUND', 'no such request in this session');
    return r;
  }

  getRequest(session: SessionRecord, id: string): RequestView {
    return this.view(this.own(session, id));
  }

  listRequests(session: SessionRecord, limit = 50): RequestView[] {
    return this.requests.where('session_id = ?', [session.id], Math.min(limit, 200)).map((r) => this.view(r));
  }

  async waitRequest(session: SessionRecord, id: string, waitMs: number): Promise<RequestView> {
    const r = this.own(session, id);
    if (!isTerminal(r.status) && waitMs > 0) await this.waitTerminal(id, waitMs);
    return this.view(this.own(session, id));
  }

  private waitTerminal(id: string, waitMs: number): Promise<void> {
    return new Promise((resolve) => {
      let set = this.waiters.get(id);
      if (!set) {
        set = new Set();
        this.waiters.set(id, set);
      }
      const done = () => {
        clearTimeout(timer);
        set?.delete(done);
        if (set?.size === 0) this.waiters.delete(id);
        resolve();
      };
      const timer = setTimeout(done, waitMs);
      set.add(done);
    });
  }

  private notify(id: string): void {
    const set = this.waiters.get(id);
    if (set) for (const fn of [...set]) fn();
  }

  private batchView(b: BatchRecord): BatchView {
    const host = this.hosts.byId(b.hostId);
    return {
      batchId: b.id,
      host: host?.alias ?? '',
      status: b.status,
      stopOnFailure: b.stopOnFailure,
      items: this.requests.batchItems(b.id).map((r) => this.view(r)),
    };
  }

  async getBatch(session: SessionRecord, id: string, waitMs: number): Promise<BatchView> {
    const load = () => {
      const b = this.batches.get(id);
      if (!b || b.sessionId !== session.id) throw new SufoxError('NOT_FOUND', 'no such batch in this session');
      return b;
    };
    const done = (b: BatchRecord) => !['pending_approval', 'running'].includes(b.status);
    const deadline = this.now() + waitMs;
    let b = load();
    while (!done(b) && this.now() < deadline) {
      const open = this.requests.batchItems(id).find((r) => !isTerminal(r.status));
      if (!open) break;
      await this.waitTerminal(open.id, Math.min(2000, Math.max(1, deadline - this.now())));
      b = load();
    }
    return this.batchView(load());
  }

  private permissionView(p: PermissionRecord): PermissionView {
    const now = this.iso();
    const session = this.sessions.byId(p.sessionId);
    const exhausted = p.usageLimit !== null && p.usedCount >= p.usageLimit;
    return {
      id: p.id,
      sessionId: p.sessionId,
      sessionLabel: session?.label ?? 'unknown session',
      host: this.hosts.byId(p.hostId)?.alias ?? '(deleted host)',
      kind: p.kind,
      runAs: p.runAs,
      argv: p.argv,
      createdAt: p.createdAt,
      expiresAt: p.expiresAt,
      usageLimit: p.usageLimit,
      usedCount: p.usedCount,
      revokedAt: p.revokedAt,
      active: p.revokedAt === null && p.expiresAt > now && !exhausted && (session ? this.sessionAlive(session) : false),
    };
  }

  listPermissions(session: SessionRecord | null): PermissionView[] {
    return this.permissions.list(session?.id).map((p) => this.permissionView(p));
  }

  /** Revoking only ever reduces access, so the owner session may do it as well as the admin. */
  revokePermission(session: SessionRecord | null, id: string): PermissionView {
    const p = this.permissions.get(id);
    if (!p || (session && p.sessionId !== session.id)) throw new SufoxError('NOT_FOUND', 'no such permission');
    if (this.permissions.revoke(id, this.iso())) {
      this.audit.append({
        type: 'permission.revoked',
        sessionId: p.sessionId,
        hostId: p.hostId,
        hostAlias: this.hosts.byId(p.hostId)?.alias ?? null,
        details: { permissionId: id, by: session ? 'session' : 'admin' },
      });
      this.emit('permissions', null);
    }
    return this.permissionView(this.permissions.get(id) as PermissionRecord);
  }

  auditForSession(session: SessionRecord, limit: number): AuditEventView[] {
    return this.audit.query({ sessionId: session.id, limit });
  }

  // --------------------------------------------------------------------------------- agent: create

  private guardCreate(session: SessionRecord): void {
    if (this.locked) {
      throw new SufoxError('BROKER_LOCKED', 'Sufox is locked; the owner must unlock it in the Sufox UI', { reason: this.lockReason });
    }
    const now = this.now();
    const recentDenials = (this.denials.get(session.id) ?? []).filter((t) => now - t < 10 * 60_000);
    if (recentDenials.length >= 3 && now - (recentDenials[recentDenials.length - 1] as number) < 5 * 60_000) {
      throw new SufoxError('RATE_LIMITED', 'several recent requests from this session were denied; wait before asking again', { retryAfterSec: 300 });
    }
    if (!this.rate.take(session.id, now)) {
      throw new SufoxError('RATE_LIMITED', 'too many requests from this session; slow down', { retryAfterSec: 60 });
    }
    if (this.requests.countPending(session.id) >= LIMITS.maxPendingPerSession) {
      throw new SufoxError('RATE_LIMITED', 'this session already has the maximum number of requests waiting for approval');
    }
    if (this.requests.countPending() >= LIMITS.maxPendingTotal) {
      throw new SufoxError('RATE_LIMITED', 'too many requests are waiting for approval');
    }
  }

  private usableHost(alias: string, kind: RequestKind): HostRecord {
    const h = this.hosts.byAlias(alias);
    if (!h) throw new SufoxError('HOST_NOT_FOUND', `no host named "${plainText(alias, 80)}" is registered in Sufox`);
    if (!h.enabled) throw new SufoxError('HOST_DISABLED', `host "${h.alias}" is disabled in Sufox`);
    if (!h.verifiedAt || (h.kind === 'ssh' && h.hostKeys.length === 0)) {
      throw new SufoxError('HOST_NOT_VERIFIED', `host "${h.alias}" has not been verified; the owner must verify it in the Sufox UI`);
    }
    if (kind !== 'exec') {
      if (h.mode === 'password') {
        if (h.credentialState === 'suspect') {
          throw new SufoxError('AUTH_FAILED', `the stored sudo password for "${h.alias}" was rejected earlier; the owner must update it in the Sufox UI`);
        }
        if (!h.credentialRef && h.probe?.sudoAuth !== 'none') {
          throw new SufoxError('CREDENTIAL_MISSING', `no sudo credential is configured for "${h.alias}"; the owner must add it in the Sufox UI`);
        }
        if (h.probe && h.probe.problems.length > 0) {
          throw new SufoxError('UNSUPPORTED_CONFIGURATION', `host "${h.alias}" cannot be used for privileged commands: ${h.probe.problems[0]}`);
        }
      } else if (h.mode === 'remote') {
        if (!h.remote) throw new SufoxError('UNSUPPORTED_CONFIGURATION', `Sufox Remote is not set up for "${h.alias}"`);
        if (kind === 'file_write') throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'file writes are not available through Sufox Remote');
      }
    }
    return h;
  }

  private buildSpec(h: HostRecord, kind: RequestKind, argv: string[], runAs: string | null, timeoutMs: number | undefined, file: ExecutionSpec['file']): ExecutionSpec {
    return {
      v: 1,
      kind,
      host: hostSnapshot(h),
      runAs,
      argv,
      file,
      timeoutMs: Math.min(timeoutMs ?? this.settings.commandTimeoutSec * 1000, LIMITS.maxTimeoutMs),
      maxOutputBytes: LIMITS.defaultOutputBytes,
    };
  }

  private newRecord(session: SessionRecord, h: HostRecord, spec: ExecutionSpec, reason: string | undefined, risk: RiskAssessment, extra: Partial<RequestRecord> = {}): RequestRecord {
    const now = this.now();
    return {
      id: crypto.randomUUID(),
      sessionId: session.id,
      batchId: null,
      batchIndex: null,
      hostId: h.id,
      hostAlias: h.alias,
      kind: spec.kind,
      spec,
      specDigest: specDigest(spec),
      payload: null,
      reason: reason ? plainText(reason, LIMITS.maxReasonChars) : null,
      risk,
      status: 'pending_approval',
      error: null,
      createdAt: new Date(now).toISOString(),
      deadline: new Date(now + this.settings.approvalTimeoutSec * 1000).toISOString(),
      decidedAt: null,
      decision: null,
      approvedDigest: null,
      permissionId: null,
      grantConsumedAt: null,
      startedAt: null,
      finishedAt: null,
      exitCode: null,
      durationMs: null,
      truncated: false,
      ...extra,
    };
  }

  private auditRequest(type: string, r: RequestRecord, details: Record<string, unknown> = {}): void {
    this.audit.append({
      type,
      requestId: r.id,
      sessionId: r.sessionId,
      hostId: r.hostId,
      hostAlias: r.hostAlias,
      details: {
        kind: r.kind,
        ...(r.spec.argv.length ? { argv: redactArgv(r.spec.argv).argv } : {}),
        ...(r.spec.file ? { path: r.spec.file.path, contentSha256: r.spec.file.contentSha256 } : {}),
        ...(r.spec.runAs ? { runAs: r.spec.runAs } : {}),
        ...(r.batchId ? { batchId: r.batchId } : {}),
        digest: r.specDigest,
        ...details,
      },
    });
  }

  /** Records a request that policy refused, so the owner can see what was attempted. */
  private rejectAndRecord(session: SessionRecord, h: HostRecord, spec: ExecutionSpec, reason: string | undefined, risk: RiskAssessment, error: SufoxError): never {
    const record = this.newRecord(session, h, this.redactedSpec(spec), reason ? redactText(reason) : undefined, risk, {
      status: 'rejected',
      error: error.toBody(),
    });
    record.specDigest = specDigest(spec);
    this.requests.insert(record);
    this.auditRequest('request.rejected', record, { code: error.code, risk: risk.level });
    this.emit('request', { id: record.id, status: 'rejected' });
    throw error;
  }

  private findPermission(session: SessionRecord, h: HostRecord, spec: ExecutionSpec): PermissionRecord | null {
    if (!this.settings.permissions[h.environment]) return null;
    if (!this.sessionAlive(session)) return null;
    const now = this.iso();
    for (const p of this.permissions.candidates(session.id, h.id, spec.kind, now)) {
      if ((p.runAs ?? null) !== (spec.runAs ?? null)) continue;
      if (!matchesConstraints(p.argv, spec.argv)) continue;
      if (this.permissions.use(p.id, now)) return p;
    }
    return null;
  }

  async createCommand(session: SessionRecord, input: CreateCommandRequest): Promise<RequestView> {
    this.guardCreate(session);
    const h = this.usableHost(input.host, input.kind);
    const argv = [input.command, ...input.args];
    const runAs = input.kind === 'sudo' ? (input.runAs ?? 'root') : null;
    if (input.kind === 'exec' && input.runAs) throw new SufoxError('INVALID_REQUEST', 'exec runs as the SSH user; use sudo to run as another user');
    if (runAs) checkRunAs(runAs);
    if (input.kind === 'sudo' && h.mode === 'restricted' && runAs !== 'root') {
      throw new SufoxError('POLICY_DENIED', 'Restricted Access Mode runs its allowed actions as root only');
    }
    const spec = this.buildSpec(h, input.kind, argv, runAs, input.timeoutMs, null);
    const risk = assessRisk({ kind: input.kind, argv, runAs, environment: h.environment });

    if (input.kind === 'exec' && h.execPolicy === 'deny') {
      this.rejectAndRecord(session, h, spec, input.reason, risk, new SufoxError('POLICY_DENIED', `unprivileged exec is disabled for "${h.alias}"`));
    }
    try {
      checkCommand({
        argv,
        allowInterpreters: h.allowInterpreters,
        allowedActions: input.kind === 'sudo' && h.mode === 'restricted' ? (h.restrictedActions ?? []) : null,
      });
    } catch (e) {
      if (e instanceof SufoxError && e.code === 'POLICY_DENIED') this.rejectAndRecord(session, h, spec, input.reason, risk, e);
      throw e;
    }

    // The same request asked twice while the first still waits is the same request: one dialog, one run.
    const dup = this.requests.where("session_id = ? AND spec_digest = ? AND status = 'pending_approval' AND batch_id IS NULL", [session.id, specDigest(spec)], 1).at(0);
    if (dup) return this.view(dup);

    const record = this.newRecord(session, h, spec, input.reason, risk);
    const critical = needsTypedConfirmation(risk, h.environment);

    let auto: Decision | null = null;
    if (input.kind === 'exec' && h.execPolicy === 'allow' && risk.level !== 'critical') auto = { by: 'policy', note: 'host exec policy: allow' };
    if (!auto && !critical) {
      const p = this.findPermission(session, h, spec);
      if (p) {
        auto = { by: 'permission' };
        record.permissionId = p.id;
      }
    }
    if (auto) {
      record.status = 'approved';
      record.decision = auto;
      record.decidedAt = record.createdAt;
      record.approvedDigest = record.specDigest;
      this.requests.insert(record);
      this.auditRequest('request.created', record, { risk: risk.level, reason: record.reason ? redactText(record.reason) : null });
      this.auditRequest('request.auto_approved', record, { by: auto.by, permissionId: record.permissionId });
      if (record.permissionId) this.emit('permissions', null);
      this.emit('request', { id: record.id, status: 'approved' });
      void this.execute(record.id);
      return this.view(this.requests.get(record.id) as RequestRecord);
    }

    this.requests.insert(record);
    this.auditRequest('request.created', record, { risk: risk.level, reason: record.reason ? redactText(record.reason) : null });
    this.announce(record);
    return this.view(record);
  }

  private announce(r: RequestRecord): void {
    this.emit('request', { id: r.id, status: r.status, pending: true, host: r.hostAlias });
    if (this.uiConnections === 0) this.deps.onNeedUi?.(`approval needed for ${r.hostAlias}`);
  }

  async createBatch(session: SessionRecord, input: CreateBatchRequest): Promise<BatchView> {
    this.guardCreate(session);
    const h = this.usableHost(input.host, 'sudo');
    if (h.mode === 'remote' && !h.remote) throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'Sufox Remote is not set up for this host');
    const specs: { spec: ExecutionSpec; risk: RiskAssessment }[] = [];
    for (const item of input.items) {
      const argv = [item.command, ...item.args];
      const runAs = item.runAs ?? 'root';
      checkRunAs(runAs);
      // A batch is all-or-nothing at creation: one item the policy refuses refuses the whole list.
      checkCommand({ argv, allowInterpreters: h.allowInterpreters, allowedActions: h.mode === 'restricted' ? (h.restrictedActions ?? []) : null });
      specs.push({
        spec: this.buildSpec(h, 'sudo', argv, runAs, item.timeoutMs, null),
        risk: assessRisk({ kind: 'sudo', argv, runAs, environment: h.environment }),
      });
    }
    const now = this.now();
    const batch: BatchRecord = {
      id: crypto.randomUUID(),
      sessionId: session.id,
      hostId: h.id,
      reason: input.reason ? plainText(input.reason, LIMITS.maxReasonChars) : null,
      stopOnFailure: input.stopOnFailure,
      digest: batchDigest(
        specs.map((s) => specDigest(s.spec)),
        input.stopOnFailure,
      ),
      status: 'pending_approval',
      createdAt: new Date(now).toISOString(),
      deadline: new Date(now + this.settings.approvalTimeoutSec * 1000).toISOString(),
    };
    this.deps.db.transaction(() => {
      this.batches.insert(batch);
      specs.forEach((s, i) => {
        const record = this.newRecord(session, h, s.spec, input.reason, s.risk, { batchId: batch.id, batchIndex: i });
        this.requests.insert(record);
        this.auditRequest('request.created', record, { risk: s.risk.level, reason: record.reason ? redactText(record.reason) : null });
      });
    })();
    this.emit('request', { batchId: batch.id, pending: true, host: h.alias });
    if (this.uiConnections === 0) this.deps.onNeedUi?.(`approval needed for ${h.alias}`);
    return this.batchView(batch);
  }

  async createFileWrite(session: SessionRecord, input: CreateFileWriteRequest): Promise<RequestView> {
    this.guardCreate(session);
    const h = this.usableHost(input.host, 'file_write');
    if (h.mode === 'restricted') throw new SufoxError('POLICY_DENIED', 'file writes are not available in Restricted Access Mode');
    if (input.path.split('/').includes('..') || input.path.endsWith('/')) {
      throw new SufoxError('INVALID_REQUEST', 'the path must name a file, without ".." components');
    }
    const content = new TextEncoder().encode(input.content);
    if (content.length > LIMITS.maxFileBytes) throw new SufoxError('INVALID_REQUEST', 'the file is too large');
    const mode = input.mode ? input.mode.padStart(4, '0') : '0644';
    const file = { path: input.path, contentSha256: sha256Hex(content), contentBytes: content.length, mode, backup: true };
    const spec = this.buildSpec(h, 'file_write', [], 'root', 60_000, file);
    const risk = assessRisk({ kind: 'file_write', argv: [], runAs: 'root', environment: h.environment, filePath: input.path });
    const dup = this.requests.where("session_id = ? AND spec_digest = ? AND status = 'pending_approval'", [session.id, specDigest(spec)], 1).at(0);
    if (dup) return this.view(dup);
    const record = this.newRecord(session, h, spec, input.reason, risk, { payload: content });
    this.requests.insert(record);
    this.auditRequest('request.created', record, { risk: risk.level, reason: record.reason ? redactText(record.reason) : null });
    this.announce(record);
    return this.view(record);
  }

  // --------------------------------------------------------------------------------- agent: cancel

  async cancelRequest(session: SessionRecord, id: string): Promise<RequestView> {
    const r = this.own(session, id);
    this.cancel(r, 'cancelled by the client');
    return this.view(this.own(session, id));
  }

  private cancel(r: RequestRecord, why: string): void {
    const iso = this.iso();
    const error: ErrorBody = { code: 'CANCELLED', message: why };
    if (r.status === 'pending_approval' || r.status === 'approved') {
      if (this.requests.transition(r.id, r.status, 'cancelled', { error: JSON.stringify(error), finished_at: iso })) {
        this.auditRequest('request.cancelled', r, { why });
        this.finishBookkeeping(r);
      }
    } else if (r.status === 'executing') {
      // The executor reports how the stop ended; the state changes when it returns.
      this.running.get(r.id)?.abort();
      this.auditRequest('execution.cancel_requested', r, { why });
    }
  }

  private finishBookkeeping(r: RequestRecord): void {
    this.scrub(r);
    this.notify(r.id);
    this.emit('request', { id: r.id, status: this.requests.get(r.id)?.status });
    if (r.batchId) this.settleBatch(r.batchId);
  }

  private redactedSpec(spec: ExecutionSpec): ExecutionSpec {
    return { ...spec, argv: redactArgv(spec.argv).argv };
  }

  private scrub(r: RequestRecord): void {
    this.requests.scrub(r.id, this.redactedSpec(r.spec));
  }

  private sweep(): void {
    const iso = this.iso();
    for (const r of this.requests.where("status = 'pending_approval' AND deadline < ?", [iso])) {
      const error: ErrorBody = {
        code: 'APPROVAL_TIMEOUT',
        message: this.uiConnections > 0 ? 'nobody approved the request in time' : 'nobody approved the request in time (the Sufox desktop app was not running)',
      };
      if (this.requests.transition(r.id, 'pending_approval', 'expired', { error: JSON.stringify(error), finished_at: iso })) {
        this.auditRequest('request.expired', r);
        this.finishBookkeeping(r);
      }
    }
    const cutoff = this.now() - RESULT_TTL_MS;
    for (const [id, res] of this.results) if (res.at < cutoff) this.results.delete(id);
  }

  private settleBatch(batchId: string): void {
    const b = this.batches.get(batchId);
    if (!b) return;
    const items = this.requests.batchItems(batchId);
    if (items.some((i) => !isTerminal(i.status))) return;
    if (b.status === 'pending_approval') {
      const status = items.every((i) => i.status === 'expired') ? 'expired' : items.every((i) => i.status === 'cancelled') ? 'cancelled' : 'denied';
      this.batches.setStatus(batchId, status, 'pending_approval');
    }
  }

  // ------------------------------------------------------------------------------- admin: decisions

  private requireUnlocked(): void {
    if (this.locked) throw new SufoxError('BROKER_LOCKED', 'Sufox is locked');
  }

  private osAuthRequired(risk: RiskAssessment, environment: Environment): boolean {
    switch (this.settings.osAuth) {
      case 'always':
        return true;
      case 'production':
        return environment === 'production' || risk.level === 'critical';
      case 'critical':
        return risk.level === 'critical';
      default:
        return false;
    }
  }

  private async requireOsAuth(message: string, ctx: AdminContext): Promise<void> {
    const port = this.deps.osAuth;
    if (!port || !(await port.available())) {
      throw new SufoxError('OS_AUTH_UNAVAILABLE', 'this action requires confirmation by the operating system, which is not set up on this machine (see `sufox doctor`)');
    }
    const res = await port.verify(message, ctx.pid);
    if (res === 'unavailable') throw new SufoxError('OS_AUTH_UNAVAILABLE', 'the operating system could not ask for confirmation');
    if (res !== 'ok') throw new SufoxError('OS_AUTH_FAILED', 'the operating system did not confirm the action');
  }

  adminRequestView(r: RequestRecord, withContent = false): AdminRequestView {
    const session = this.sessions.byId(r.sessionId);
    const host = this.hosts.byId(r.hostId);
    const env = host?.environment ?? 'other';
    return {
      ...this.view(r),
      specDigest: r.specDigest,
      display: r.kind === 'file_write' ? `write ${r.spec.file?.path ?? ''}` : displayCommand(r.spec.argv),
      session: {
        id: r.sessionId,
        label: session?.label ?? 'unknown session',
        identity: session?.identity ?? { status: 'unverified', displayName: 'Unverified client', claimedName: null, clientKind: 'other', process: null, ancestry: [] },
        alive: session ? this.sessionAlive(session) : false,
      },
      hostDetail: {
        alias: r.spec.host.alias,
        hostname: r.spec.host.hostname,
        port: r.spec.host.port,
        sshUser: r.spec.host.sshUser,
        environment: env,
        mode: r.spec.host.mode,
        hostKeyFingerprint: r.spec.host.hostKeyFingerprint,
      },
      requiresTypedConfirmation: needsTypedConfirmation(r.risk, env),
      requiresOsAuth: this.osAuthRequired(r.risk, env),
      permissionAllowed: r.kind !== 'file_write' && this.settings.permissions[env] && !needsTypedConfirmation(r.risk, env) && r.batchId === null && !shellEscape(r.spec.argv),
      timeoutMs: r.spec.timeoutMs,
      file: r.spec.file
        ? {
            path: r.spec.file.path,
            bytes: r.spec.file.contentBytes,
            mode: r.spec.file.mode,
            backup: r.spec.file.backup,
            content: withContent && r.payload ? new TextDecoder('utf-8', { fatal: false }).decode(r.payload) : null,
          }
        : null,
      decision: r.decision,
    };
  }

  adminListRequests(filter: { status?: 'pending' | 'history' | 'all'; host?: string; sessionId?: string; limit?: number } = {}): AdminRequestView[] {
    const where: string[] = [];
    const params: string[] = [];
    if (filter.status === 'pending') where.push("status IN ('pending_approval', 'approved', 'executing')");
    else if (filter.status === 'history') where.push("status NOT IN ('pending_approval', 'approved', 'executing')");
    if (filter.host) {
      where.push('host_alias = ?');
      params.push(filter.host);
    }
    if (filter.sessionId) {
      where.push('session_id = ?');
      params.push(filter.sessionId);
    }
    return this.requests.where(where.length ? where.join(' AND ') : '1=1', params, Math.min(filter.limit ?? 100, 500)).map((r) => this.adminRequestView(r));
  }

  adminGetRequest(id: string): AdminRequestView {
    const r = this.requests.get(id);
    if (!r) throw new SufoxError('NOT_FOUND', 'no such request');
    return this.adminRequestView(r, true);
  }

  adminGetBatch(id: string): { batch: BatchView; digest: string; reason: string | null; items: AdminRequestView[] } {
    const b = this.batches.get(id);
    if (!b) throw new SufoxError('NOT_FOUND', 'no such batch');
    return { batch: this.batchView(b), digest: b.digest, reason: b.reason, items: this.requests.batchItems(id).map((r) => this.adminRequestView(r)) };
  }

  private pendingForDecision(id: string): { r: RequestRecord; host: HostRecord } {
    const r = this.requests.get(id);
    if (!r) throw new SufoxError('NOT_FOUND', 'no such request');
    if (r.status !== 'pending_approval') throw new SufoxError('INVALID_REQUEST', `the request is no longer waiting (${r.status})`);
    if (r.deadline < this.iso()) throw new SufoxError('APPROVAL_TIMEOUT', 'the request has expired');
    const host = this.hosts.byId(r.hostId);
    if (!host) throw new SufoxError('HOST_NOT_FOUND', 'the host of this request no longer exists');
    return { r, host };
  }

  async approve(id: string, input: ApproveInput, ctx: AdminContext): Promise<AdminRequestView> {
    this.requireUnlocked();
    const { r, host } = this.pendingForDecision(id);
    if (r.batchId) throw new SufoxError('INVALID_REQUEST', 'this request is part of a batch; decide the batch');
    if (input.specDigest !== r.specDigest || specDigest(r.spec) !== r.specDigest) {
      throw new SufoxError('INVALID_REQUEST', 'the request shown is not the request stored; reload and review it again');
    }
    const typed = needsTypedConfirmation(r.risk, host.environment);
    if (typed && input.confirmText !== host.alias) {
      throw new SufoxError('INVALID_REQUEST', `type the host name "${host.alias}" to confirm this request`);
    }
    if (r.kind === 'file_write') {
      if (!input.fileBase) throw new SufoxError('INVALID_REQUEST', 'review the current file content before approving a file write');
      if (input.fileBase.kind === 'existing' && !/^[0-9a-f]{64}$/.test(input.fileBase.sha256)) throw new SufoxError('INVALID_REQUEST', 'malformed file hash');
    }
    let osAuth = false;
    if (this.osAuthRequired(r.risk, host.environment)) {
      await this.requireOsAuth(`Approve on ${host.alias}: ${r.kind === 'file_write' ? `write ${r.spec.file?.path}` : displayCommand(r.spec.argv)}`.slice(0, 300), ctx);
      osAuth = true;
    }
    const decision: Decision = { by: 'user', channel: ctx.channel, osAuth, typedConfirmation: typed };
    if (input.fileBase) decision.fileBase = input.fileBase;
    const iso = this.iso();
    // The OS dialog can take a while: the request must still be pending, and unexpired, when it returns.
    if (r.deadline < iso || this.locked) throw new SufoxError('APPROVAL_TIMEOUT', 'the request expired or Sufox was locked while confirming');
    const ok = this.requests.transition(id, 'pending_approval', 'approved', {
      decided_at: iso,
      decision: JSON.stringify(decision),
      approved_digest: r.specDigest,
    });
    if (!ok) throw new SufoxError('INVALID_REQUEST', 'the request is no longer waiting');
    this.auditRequest('request.approved', r, { channel: ctx.channel, osAuth, typedConfirmation: typed, approverExe: ctx.exe });
    this.denials.delete(r.sessionId);

    if (input.permission) {
      try {
        this.createPermission(
          {
            sessionId: r.sessionId,
            hostId: host.id,
            kind: r.kind,
            runAs: r.spec.runAs,
            argv: r.spec.argv.map((a) => ({ eq: a })),
            ttlSec: input.permission.ttlSec,
            maxUses: input.permission.maxUses ?? null,
            sourceRequest: r.id,
          },
          r.risk,
        );
      } catch (e) {
        // The approval stands; the standing permission was not possible and that is recorded.
        this.auditRequest('permission.refused', r, { code: e instanceof SufoxError ? e.code : 'INTERNAL' });
      }
    }
    this.emit('request', { id, status: 'approved' });
    void this.execute(id);
    return this.adminRequestView(this.requests.get(id) as RequestRecord);
  }

  deny(id: string, ctx: AdminContext, note?: string): AdminRequestView {
    const r = this.requests.get(id);
    if (!r) throw new SufoxError('NOT_FOUND', 'no such request');
    if (r.status !== 'pending_approval') throw new SufoxError('INVALID_REQUEST', `the request is no longer waiting (${r.status})`);
    this.denyRecord(r, ctx, note);
    return this.adminRequestView(this.requests.get(id) as RequestRecord);
  }

  private denyRecord(r: RequestRecord, ctx: AdminContext, note?: string): void {
    const iso = this.iso();
    const error: ErrorBody = { code: 'APPROVAL_DENIED', message: note ? `the owner denied the request: ${plainText(note, 200)}` : 'the owner denied the request' };
    const decision: Decision = { by: 'user', channel: ctx.channel };
    if (note) decision.note = plainText(note, 200);
    if (this.requests.transition(r.id, 'pending_approval', 'denied', { decided_at: iso, finished_at: iso, decision: JSON.stringify(decision), error: JSON.stringify(error) })) {
      this.auditRequest('request.denied', r, { channel: ctx.channel });
      const list = this.denials.get(r.sessionId) ?? [];
      list.push(this.now());
      this.denials.set(r.sessionId, list.slice(-10));
      this.finishBookkeeping(r);
    }
  }

  /**
   * Decides a batch. The approver may allow all items or a subset; items not allowed are denied and are
   * never run. Nothing can be added to the list after it was created (spec §10.4).
   */
  async decideBatch(batchId: string, input: { digest: string; approve: string[]; confirmText?: string }, ctx: AdminContext): Promise<BatchView> {
    this.requireUnlocked();
    const b = this.batches.get(batchId);
    if (!b) throw new SufoxError('NOT_FOUND', 'no such batch');
    if (b.status !== 'pending_approval') throw new SufoxError('INVALID_REQUEST', `the batch is no longer waiting (${b.status})`);
    if (b.deadline < this.iso()) throw new SufoxError('APPROVAL_TIMEOUT', 'the batch has expired');
    const items = this.requests.batchItems(batchId);
    const host = this.hosts.byId(b.hostId);
    if (!host) throw new SufoxError('HOST_NOT_FOUND', 'the host of this batch no longer exists');
    if (
      input.digest !== b.digest ||
      batchDigest(
        items.map((i) => specDigest(i.spec)),
        b.stopOnFailure,
      ) !== b.digest
    ) {
      throw new SufoxError('INVALID_REQUEST', 'the batch shown is not the batch stored; reload and review it again');
    }
    const approveSet = new Set(input.approve);
    for (const id of approveSet) if (!items.some((i) => i.id === id)) throw new SufoxError('INVALID_REQUEST', 'unknown item in the decision');
    const approved = items.filter((i) => approveSet.has(i.id));
    const typed = approved.some((i) => needsTypedConfirmation(i.risk, host.environment));
    if (typed && input.confirmText !== host.alias) throw new SufoxError('INVALID_REQUEST', `type the host name "${host.alias}" to confirm this batch`);
    let osAuth = false;
    if (approved.some((i) => this.osAuthRequired(i.risk, host.environment))) {
      await this.requireOsAuth(`Approve ${approved.length} command(s) on ${host.alias}`, ctx);
      osAuth = true;
    }
    const iso = this.iso();
    if (b.deadline < iso || this.locked) throw new SufoxError('APPROVAL_TIMEOUT', 'the batch expired or Sufox was locked while confirming');
    const decision: Decision = { by: 'user', channel: ctx.channel, osAuth, typedConfirmation: typed };
    if (!this.batches.setStatus(batchId, approved.length > 0 ? 'running' : 'denied', 'pending_approval')) {
      throw new SufoxError('INVALID_REQUEST', 'the batch is no longer waiting');
    }
    for (const item of items) {
      if (approveSet.has(item.id)) {
        if (this.requests.transition(item.id, 'pending_approval', 'approved', { decided_at: iso, decision: JSON.stringify(decision), approved_digest: item.specDigest })) {
          this.auditRequest('request.approved', item, { channel: ctx.channel, osAuth, typedConfirmation: typed, approverExe: ctx.exe });
        }
      } else if (item.status === 'pending_approval') {
        this.denyRecord(item, ctx);
      }
    }
    if (approved.length > 0) {
      this.denials.delete(b.sessionId);
      void this.runBatch(batchId);
    }
    this.emit('request', { batchId, status: approved.length > 0 ? 'running' : 'denied' });
    return this.batchView(this.batches.get(batchId) as BatchRecord);
  }

  denyBatch(batchId: string, ctx: AdminContext): BatchView {
    const b = this.batches.get(batchId);
    if (!b) throw new SufoxError('NOT_FOUND', 'no such batch');
    if (b.status !== 'pending_approval') throw new SufoxError('INVALID_REQUEST', `the batch is no longer waiting (${b.status})`);
    for (const item of this.requests.batchItems(batchId)) if (item.status === 'pending_approval') this.denyRecord(item, ctx);
    this.batches.setStatus(batchId, 'denied', 'pending_approval');
    this.emit('request', { batchId, status: 'denied' });
    return this.batchView(this.batches.get(batchId) as BatchRecord);
  }

  /** Runs the approved items in order. By default the first failure stops the rest (spec §10.4). */
  private async runBatch(batchId: string): Promise<void> {
    const b = this.batches.get(batchId);
    if (!b) return;
    let stopped = false;
    for (const item of this.requests.batchItems(batchId)) {
      const current = this.requests.get(item.id);
      if (current?.status !== 'approved') continue;
      if (stopped) {
        const error: ErrorBody = { code: 'CANCELLED', message: 'not run: an earlier step of the batch did not succeed' };
        if (this.requests.transition(item.id, 'approved', 'cancelled', { error: JSON.stringify(error), finished_at: this.iso() })) {
          this.auditRequest('request.cancelled', current, { why: 'earlier batch step failed' });
          this.scrub(current);
          this.notify(item.id);
          this.emit('request', { id: item.id, status: 'cancelled' });
        }
        continue;
      }
      await this.execute(item.id);
      const after = this.requests.get(item.id);
      if (b.stopOnFailure && after?.status !== 'succeeded') stopped = true;
    }
    this.batches.setStatus(batchId, stopped ? 'stopped' : 'completed', 'running');
    this.emit('request', { batchId, status: stopped ? 'stopped' : 'completed' });
  }

  // ------------------------------------------------------------------------------------- execution

  private managedVaultId(): string {
    return this.settings.managedVault;
  }

  private bindingValue(h: HostRecord): string {
    // The Arx item is bound too: pointing a host at another item in the database must not let the sync move it.
    // So is "this computer": turning a server into one in the database must not keep its binding.
    return sha256Hex(
      canonicalJson({
        identity: hostSnapshot(h),
        credentialRef: h.credentialRef,
        remote: h.remote,
        sudoPath: h.sudoPath,
        ...(h.arx ? { arxItem: h.arx.itemId } : {}),
        ...(h.kind === 'local' ? { local: true } : {}),
      }),
    );
  }

  /**
   * Records, inside the vault, which endpoint a host's secret belongs to. The database row alone cannot
   * redirect a secret: changing address, user, key or credential there makes the binding stop matching
   * and execution stops until a human verifies the host again (spec §6.1).
   */
  private async writeBinding(h: HostRecord): Promise<void> {
    await this.deps.vaults.set(`${this.managedVaultId()}:${bindingLocator(h.id)}`, new TextEncoder().encode(this.bindingValue(h)));
  }

  private async checkBinding(h: HostRecord): Promise<void> {
    let stored: Uint8Array;
    try {
      stored = await this.deps.vaults.get(`${this.managedVaultId()}:${bindingLocator(h.id)}`);
    } catch (e) {
      if (e instanceof SufoxError && e.code === 'CREDENTIAL_MISSING') {
        throw new SufoxError('HOST_IDENTITY_CHANGED', `host "${h.alias}" is not bound to a verified identity; verify it again in the Sufox UI`);
      }
      throw e;
    }
    if (new TextDecoder().decode(stored) !== this.bindingValue(h)) {
      throw new SufoxError('HOST_IDENTITY_CHANGED', `the registration of "${h.alias}" changed since it was verified; verify it again in the Sufox UI. Nothing was sent.`);
    }
  }

  private async signingKey(create: boolean): Promise<SigningKey> {
    const ref = `${this.managedVaultId()}:${SIGNING_KEY_LOCATOR}`;
    try {
      const raw = await this.deps.vaults.get(ref);
      try {
        return JSON.parse(new TextDecoder().decode(raw)) as SigningKey;
      } finally {
        raw.fill(0);
      }
    } catch (e) {
      if (!(e instanceof SufoxError) || e.code !== 'CREDENTIAL_MISSING' || !create) throw e;
      const key = generateSigningKey();
      await this.deps.vaults.set(ref, new TextEncoder().encode(JSON.stringify(key)));
      this.audit.append({ type: 'remote.signing_key_created', details: { keyId: key.keyId } });
      return key;
    }
  }

  /** Everything is checked again right before running: an approval is for a spec, not for a moment (spec §10.1). */
  private async revalidate(r: RequestRecord): Promise<HostRecord> {
    if (this.locked) throw new SufoxError('BROKER_LOCKED', 'Sufox was locked before the command ran');
    if (!r.decision || r.approvedDigest !== r.specDigest || specDigest(r.spec) !== r.specDigest) {
      throw new SufoxError('INVALID_REQUEST', 'the approved request does not match what is stored; nothing was run');
    }
    const h = this.hosts.byId(r.hostId);
    if (!h) throw new SufoxError('HOST_NOT_FOUND', 'the host was removed');
    if (!h.enabled) throw new SufoxError('HOST_DISABLED', `host "${h.alias}" was disabled`);
    if (!h.verifiedAt) throw new SufoxError('HOST_NOT_VERIFIED', `host "${h.alias}" is no longer verified`);
    if (canonicalJson(hostSnapshot(h)) !== canonicalJson(r.spec.host)) {
      throw new SufoxError('HOST_IDENTITY_CHANGED', `host "${h.alias}" changed after the request was made; ask again. Nothing was sent.`);
    }
    if (r.decision.by === 'permission') {
      const p = r.permissionId ? this.permissions.get(r.permissionId) : null;
      const session = this.sessions.byId(r.sessionId);
      if (!p || p.revokedAt !== null || !session || !this.sessionAlive(session)) {
        throw new SufoxError('APPROVAL_DENIED', 'the permission this request relied on was revoked');
      }
    }
    if (r.kind !== 'exec') {
      await this.checkBinding(h);
      if (h.mode === 'password') {
        if (h.credentialState === 'suspect') throw new SufoxError('AUTH_FAILED', 'the stored sudo password was rejected earlier; update it in the Sufox UI');
        if (h.credentialRef && !(await this.deps.vaults.has(h.credentialRef))) {
          throw new SufoxError('CREDENTIAL_MISSING', 'the credential for this host is gone from the secret store');
        }
      }
    }
    return h;
  }

  private async operationFor(r: RequestRecord, h: HostRecord): Promise<{ op: Operation; secret?: () => Promise<Uint8Array> }> {
    if (r.kind === 'exec') return { op: { type: 'exec', argv: r.spec.argv } };
    const ref = h.credentialRef;
    const secret = h.mode === 'password' && ref ? () => this.deps.vaults.get(ref) : undefined;
    const auth = h.mode === 'password' ? 'pw' : 'none';
    if (r.kind === 'file_write') {
      const file = r.spec.file;
      const base = r.decision?.fileBase;
      if (!file || !r.payload || !base) throw new SufoxError('INVALID_REQUEST', 'the file write is incomplete');
      if (sha256Hex(r.payload) !== file.contentSha256) throw new SufoxError('INVALID_REQUEST', 'the stored file content does not match what was approved');
      const op: Operation = {
        type: 'file',
        path: file.path,
        content: r.payload,
        contentSha256: file.contentSha256,
        baseSha256: base.kind === 'existing' ? base.sha256 : null,
        mode: file.mode,
        backup: file.backup,
        auth,
      };
      return secret ? { op, secret } : { op };
    }
    if (h.mode === 'remote') {
      if (!h.remote) throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'Sufox Remote is not set up for this host');
      const key = await this.signingKey(false);
      const nowSec = Math.floor(this.now() / 1000);
      const grant: Grant = {
        v: 1,
        aud: h.remote.audience,
        iat: nowSec,
        exp: nowSec + 60,
        nonce: crypto.randomUUID().replaceAll('-', ''),
        rid: r.id,
        runAs: r.spec.runAs ?? 'root',
        argv: r.spec.argv,
        timeoutSec: Math.ceil(r.spec.timeoutMs / 1000),
      };
      const line = new TextEncoder().encode(`${JSON.stringify(signGrant(grant, key))}\n`);
      return { op: { type: 'remote', gatePath: h.remote.gatePath, grantLine: line, nonce: grant.nonce } };
    }
    const op: Operation = { type: 'sudo', argv: r.spec.argv, runAs: r.spec.runAs ?? 'root', auth };
    return secret ? { op, secret } : { op };
  }

  private async execute(id: string): Promise<void> {
    const r = this.requests.get(id);
    if (r?.status !== 'approved') return;
    let host: HostRecord;
    let prepared: { op: Operation; secret?: () => Promise<Uint8Array> };
    try {
      host = await this.revalidate(r);
      prepared = await this.operationFor(r, host);
    } catch (e) {
      const error = toErrorBody(e);
      if (this.requests.transition(id, 'approved', 'rejected', { error: JSON.stringify(error), finished_at: this.iso() })) {
        this.auditRequest('request.rejected', r, { code: error.code, phase: 'revalidation' });
        this.finishBookkeeping(r);
      }
      return;
    }
    // The one-time grant: from here on this request can never be started again.
    if (!this.requests.consumeGrant(id, this.iso())) return;
    this.auditRequest('execution.started', r);
    this.emit('request', { id, status: 'executing' });

    const ac = new AbortController();
    this.running.set(id, ac);
    let outcome: Outcome;
    try {
      const opts = { timeoutMs: r.spec.timeoutMs, maxOutputBytes: r.spec.maxOutputBytes, signal: ac.signal };
      outcome = await this.deps.executor.run(host, prepared.op, prepared.secret ? { ...opts, secret: prepared.secret } : opts);
    } catch {
      // The executor is not expected to throw; if it does after the grant was consumed, the outcome is not known.
      outcome = {
        kind: 'unknown',
        error: new SufoxError('EXECUTION_UNKNOWN', 'the executor failed unexpectedly; whether the command ran is unknown'),
        stdout: '',
        stderr: '',
        truncated: false,
        passwordSent: false,
        durationMs: 0,
      };
    } finally {
      this.running.delete(id);
    }
    this.recordOutcome(r, host, outcome);
  }

  private recordOutcome(r: RequestRecord, host: HostRecord, o: Outcome): void {
    const iso = this.iso();
    let status: RequestStatus;
    let error: ErrorBody | null = null;
    const set: Record<string, string | number | null> = { finished_at: iso, duration_ms: o.durationMs };
    if (o.kind === 'completed') {
      set.exit_code = o.exitCode;
      set.truncated = o.truncated ? 1 : 0;
      this.results.set(r.id, { stdout: o.stdout, stderr: o.stderr, at: this.now() });
      if (o.stopped === 'cancel') {
        status = 'cancelled';
        error = { code: 'CANCELLED', message: 'the command was stopped on request; the host confirmed the stop' };
      } else if (o.stopped === 'timeout') {
        status = 'failed';
        error = { code: 'EXECUTION_TIMEOUT', message: 'the command exceeded its time limit and was stopped; the host confirmed the stop' };
      } else status = o.exitCode === 0 ? 'succeeded' : 'failed';
    } else if (o.kind === 'not_started') {
      status = o.error.code === 'CANCELLED' ? 'cancelled' : 'failed';
      error = o.error.toBody();
    } else {
      status = 'unknown';
      error = o.error.toBody();
      set.truncated = o.truncated ? 1 : 0;
      this.results.set(r.id, { stdout: o.stdout, stderr: o.stderr, at: this.now() });
    }
    if (error) set.error = JSON.stringify(error);
    if (!this.requests.transition(r.id, 'executing', status, set)) return;

    if (host.mode === 'password' && r.kind !== 'exec') {
      const fresh = this.hosts.byId(host.id);
      if (fresh) {
        if (o.kind === 'not_started' && o.error.code === 'AUTH_FAILED') {
          // Every further attempt would be one more failed login on the server; stop until a human looks.
          this.hosts.save({ ...fresh, credentialState: 'suspect', updatedAt: iso });
          this.emit('hosts', null);
        } else if (o.kind === 'completed' && o.passwordSent && fresh.credentialState !== 'ok') {
          this.hosts.save({ ...fresh, credentialState: 'ok', updatedAt: iso });
          this.emit('hosts', null);
        }
      }
    }
    this.auditRequest(status === 'unknown' ? 'execution.unknown' : 'execution.finished', r, {
      status,
      exitCode: o.kind === 'completed' ? o.exitCode : null,
      durationMs: o.durationMs,
      passwordSent: o.passwordSent,
      truncated: o.kind === 'not_started' ? false : o.truncated,
      ...(error ? { code: error.code } : {}),
    });
    this.finishBookkeeping(r);
  }

  // ------------------------------------------------------------------------------ lock and panic

  /** Stops new requests and denies waiting ones. Anyone may lock: it only ever reduces access. */
  async lock(reason: string, by: string): Promise<BrokerStatus> {
    if (!this.locked) {
      this.lockReason = plainText(reason, 120) || 'locked';
      this.settingsStore.setRaw(LOCKED_KEY, this.lockReason);
      this.audit.append({ type: 'broker.locked', details: { by, reason: this.lockReason } });
    }
    const iso = this.iso();
    const error: ErrorBody = { code: 'BROKER_LOCKED', message: 'Sufox was locked before the request was decided' };
    for (const r of this.requests.where("status = 'pending_approval'", [])) {
      if (this.requests.transition(r.id, 'pending_approval', 'denied', { error: JSON.stringify(error), finished_at: iso, decided_at: iso })) {
        this.auditRequest('request.denied', r, { cause: 'lock' });
        this.finishBookkeeping(r);
      }
    }
    for (const b of this.batches.pending()) this.batches.setStatus(b.id, 'denied', 'pending_approval');
    await this.deps.vaults.lockAll();
    this.emit('state', this.status());
    return this.status();
  }

  async unlock(ctx: AdminContext): Promise<BrokerStatus> {
    if (this.settings.osAuth !== 'never') await this.requireOsAuth('Unlock Sufox', ctx);
    this.lockReason = null;
    this.deps.db.query('DELETE FROM settings WHERE key = ?').run(LOCKED_KEY);
    this.audit.append({ type: 'broker.unlocked', details: { channel: ctx.channel } });
    this.emit('state', this.status());
    return this.status();
  }

  /**
   * Emergency stop (spec §11.3): lock, deny what waits, revoke every standing permission, ask running
   * commands to stop and lock the secret stores. It cannot undo what already ran, and a remote command
   * whose stop is not confirmed is reported as such.
   */
  async panic(by: string): Promise<{ deniedPending: number; revokedPermissions: number; stopRequested: { requestId: string; host: string; command: string }[] }> {
    const pending = this.requests.countPending();
    const stopRequested = [...this.running.keys()]
      .map((id) => this.requests.get(id))
      .filter((r): r is RequestRecord => r !== null)
      .map((r) => ({ requestId: r.id, host: r.hostAlias, command: displayCommand(redactArgv(r.spec.argv).argv) }));
    await this.lock('panic', by);
    const iso = this.iso();
    const revoked = this.permissions.revokeAll(iso);
    for (const r of this.requests.where("status = 'approved'", [])) this.cancel(r, 'emergency stop');
    for (const ac of this.running.values()) ac.abort();
    this.audit.append({ type: 'broker.panic', details: { by, deniedPending: pending, revokedPermissions: revoked, stopRequested: stopRequested.length } });
    this.emit('permissions', null);
    return { deniedPending: pending, revokedPermissions: revoked, stopRequested };
  }

  // --------------------------------------------------------------------------- admin: permissions

  private createPermission(
    input: { sessionId: string; hostId: string; kind: RequestKind; runAs: string | null; argv: ArgConstraint[]; ttlSec: number; maxUses: number | null; sourceRequest: string | null },
    risk: RiskAssessment | null,
  ): PermissionRecord {
    const host = this.hosts.byId(input.hostId);
    if (!host) throw new SufoxError('HOST_NOT_FOUND', 'no such host');
    if (!this.settings.permissions[host.environment]) {
      throw new SufoxError('POLICY_DENIED', `standing permissions are disabled for ${host.environment} hosts; each request needs its own approval`);
    }
    if (input.kind === 'file_write') throw new SufoxError('POLICY_DENIED', 'file writes always need their own approval');
    checkConstraints(input.argv);
    if (!(input.ttlSec >= 30) || input.ttlSec * 1000 > LIMITS.maxPermissionTtlMs) {
      throw new SufoxError('INVALID_REQUEST', 'a permission lasts between 30 seconds and 8 hours');
    }
    if (input.maxUses !== null && !(Number.isInteger(input.maxUses) && input.maxUses >= 1 && input.maxUses <= 1000)) {
      throw new SufoxError('INVALID_REQUEST', 'the use limit must be between 1 and 1000');
    }
    // The riskiest command the constraints admit decides; for exact commands that is the command itself.
    const sample = input.argv.map((c) => c.eq ?? c.oneOf?.[0] ?? 'x');
    // What a shell or an interpreter does is decided by files and input the approver did not see, and
    // those can change between uses: such commands are approved one run at a time, on any host.
    if (input.argv[0]?.eq === undefined || shellEscape(sample)) {
      throw new SufoxError('POLICY_DENIED', input.argv[0]?.eq === undefined ? 'a permission must name one exact program' : 'shells and interpreters need their own approval every time');
    }
    const worst = risk ?? assessRisk({ kind: input.kind, argv: sample, runAs: input.runAs, environment: host.environment });
    if (needsTypedConfirmation(worst, host.environment)) {
      throw new SufoxError('POLICY_DENIED', 'this command needs an explicit confirmation every time; it cannot get a standing permission');
    }
    const session = this.sessions.byId(input.sessionId);
    if (!session) throw new SufoxError('NOT_FOUND', 'no such session');
    const now = this.now();
    const p: PermissionRecord = {
      id: crypto.randomUUID(),
      sessionId: input.sessionId,
      hostId: input.hostId,
      kind: input.kind,
      runAs: input.runAs,
      argv: input.argv,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + input.ttlSec * 1000).toISOString(),
      usageLimit: input.maxUses,
      usedCount: 0,
      revokedAt: null,
      sourceRequest: input.sourceRequest,
    };
    this.permissions.insert(p);
    this.audit.append({
      type: 'permission.created',
      sessionId: p.sessionId,
      hostId: p.hostId,
      hostAlias: host.alias,
      requestId: input.sourceRequest,
      details: { permissionId: p.id, kind: p.kind, runAs: p.runAs, argv: p.argv, expiresAt: p.expiresAt, usageLimit: p.usageLimit },
    });
    this.emit('permissions', null);
    return p;
  }

  adminCreatePermission(input: { sessionId: string; host: string; kind: 'exec' | 'sudo'; runAs?: string; argv: ArgConstraint[]; ttlSec: number; maxUses?: number | null }): PermissionView {
    this.requireUnlocked();
    const host = this.hosts.byAlias(input.host);
    if (!host) throw new SufoxError('HOST_NOT_FOUND', 'no such host');
    const runAs = input.kind === 'sudo' ? (input.runAs ?? 'root') : null;
    if (runAs) checkRunAs(runAs);
    // Every command the constraints admit must be one the policy would let reach a human at all.
    const first = input.argv[0]?.eq;
    if (first) checkCommand({ argv: [first, ...input.argv.slice(1).map((c) => c.eq ?? c.oneOf?.[0] ?? 'x')], allowInterpreters: false, allowedActions: null });
    const p = this.createPermission(
      { sessionId: input.sessionId, hostId: host.id, kind: input.kind, runAs, argv: input.argv, ttlSec: input.ttlSec, maxUses: input.maxUses ?? null, sourceRequest: null },
      null,
    );
    return this.permissionView(p);
  }

  // -------------------------------------------------------------------------------- admin: hosts

  private async credentialLabel(h: HostRecord): Promise<string | null> {
    if (!h.credentialRef) return null;
    const provider = h.credentialRef.split(':')[0];
    if (provider === 'arx') {
      const arx = this.arxVault();
      try {
        const item = await arx?.describe(h.credentialRef.slice(4));
        if (item) return `Arx: ${item.name}${item.username ? ` (${item.username})` : ''}`;
      } catch {
        // locked: the label is unknown, the link itself is not
      }
      return 'Arx item';
    }
    return provider === 'file' ? 'Encrypted vault file' : 'System keychain';
  }

  private async boundState(h: HostRecord): Promise<boolean | null> {
    try {
      await this.checkBinding(h);
      return true;
    } catch (e) {
      if (e instanceof SufoxError && e.code === 'HOST_IDENTITY_CHANGED') return false;
      return null;
    }
  }

  async adminHostView(h: HostRecord): Promise<AdminHostView> {
    return {
      id: h.id,
      kind: h.kind,
      alias: h.alias,
      hostname: h.hostname,
      port: h.port,
      sshUser: h.sshUser,
      hostKeys: h.hostKeys,
      identityFiles: h.identityFiles,
      identityAgent: h.identityAgent,
      environment: h.environment,
      mode: h.mode,
      enabled: h.enabled,
      verifiedAt: h.verifiedAt,
      credential: { ref: h.credentialRef, provider: h.credentialRef?.split(':')[0] ?? null, state: h.credentialState, label: await this.credentialLabel(h) },
      sudoPath: h.sudoPath,
      probe: h.probe,
      execPolicy: h.execPolicy,
      allowInterpreters: h.allowInterpreters,
      restrictedActions: h.restrictedActions,
      remote: h.remote,
      sourceAlias: h.sourceAlias,
      bound: h.verifiedAt ? await this.boundState(h) : null,
      setUp: h.mode === 'password' ? null : this.adopted(h),
      arx: h.arx ? { itemId: h.arx.itemId, missing: h.arx.missing } : null,
    };
  }

  async adminListHosts(): Promise<AdminHostView[]> {
    return Promise.all(this.hosts.list().map((h) => this.adminHostView(h)));
  }

  adminDiscover(): { aliases: { alias: string; registered: boolean }[]; notes: { kind: string; file: string; line: number; text: string }[]; patterns: string[] } {
    const d = this.deps.executor.discover();
    const registered = new Set(this.hosts.list().flatMap((h) => [h.alias, h.sourceAlias ?? '']));
    return {
      aliases: d.aliases.map((a) => ({ alias: a.alias, registered: registered.has(a.alias) })),
      notes: d.notes.map((n) => ({ kind: n.kind, file: n.file, line: n.line, text: plainText(n.text, 200) })),
      patterns: d.patterns,
    };
  }

  /**
   * Resolves an alias through OpenSSH and fetches the keys the server presents. Nothing is trusted yet:
   * the result is what the human compares before `adminRegisterHost`.
   */
  async adminInspect(input: { alias?: string; hostname?: string; port?: number; allowMatchExec?: boolean }): Promise<{
    effective: EffectiveConfig | null;
    hostname: string;
    port: number;
    keys: (PinnedHostKey & { known: KnownState })[];
    scanError: string | null;
  }> {
    let effective: EffectiveConfig | null = null;
    if (input.alias) {
      const d = this.deps.executor.discover();
      if (d.notes.some((n) => n.kind === 'match-exec') && !input.allowMatchExec) {
        throw new SufoxError(
          'UNSUPPORTED_CONFIGURATION',
          'your SSH configuration contains "Match exec", which runs a local command whenever OpenSSH evaluates it. Confirm to let OpenSSH evaluate it for this import.',
          { needsConfirmation: 'match-exec' },
        );
      }
      effective = await this.deps.executor.resolve(input.alias);
    }
    const hostname = effective?.hostname ?? input.hostname;
    const port = effective?.port ?? input.port ?? 22;
    if (!hostname) throw new SufoxError('INVALID_REQUEST', 'a host name is required');
    let keys: (PinnedHostKey & { known: KnownState })[] = [];
    let scanError: string | null = null;
    try {
      const scanned = await this.deps.executor.scanKeys(hostname, port);
      const known = await this.deps.executor.knownHosts(hostname, port, scanned);
      keys = scanned.map((k) => ({ ...k, known: known[k.fingerprint] ?? 'unknown' }));
    } catch (e) {
      scanError = e instanceof SufoxError ? e.message : 'the host key could not be fetched';
    }
    return { effective, hostname, port, keys, scanError };
  }

  private validateHostInput(input: RegisterHostInput): void {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(input.alias)) throw new SufoxError('INVALID_REQUEST', 'invalid alias');
    if (!/^(?!-)[A-Za-z0-9._:%-]{1,253}$/.test(input.hostname)) throw new SufoxError('INVALID_REQUEST', 'invalid host name');
    if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) throw new SufoxError('INVALID_REQUEST', 'invalid port');
    if (!/^[A-Za-z_][A-Za-z0-9_.-]*\$?$/.test(input.sshUser)) throw new SufoxError('INVALID_REQUEST', 'invalid SSH user');
    if (input.hostKeys.length === 0) throw new SufoxError('INVALID_REQUEST', 'at least one verified host key is required');
    for (const k of input.hostKeys) {
      if (!/^[a-z0-9@.-]+$/.test(k.type) || !/^[A-Za-z0-9+/]+=*$/.test(k.key)) throw new SufoxError('INVALID_REQUEST', 'malformed host key');
    }
    for (const f of [...input.identityFiles, ...(input.certificateFiles ?? [])]) {
      if (!f.startsWith('/') || /[\0\n\r]/.test(f)) throw new SufoxError('INVALID_REQUEST', 'identity files must be absolute paths');
    }
    const agent = input.identityAgent ?? 'env';
    if (agent !== 'env' && agent !== 'none' && !agent.startsWith('/')) throw new SufoxError('INVALID_REQUEST', 'invalid identity agent');
  }

  /** Registers a host with the identity a human just verified, probes it and binds it. */
  async adminRegisterHost(input: RegisterHostInput, ctx: AdminContext): Promise<AdminHostView> {
    this.requireUnlocked();
    this.validateHostInput(input);
    if (this.hosts.byAlias(input.alias)) throw new SufoxError('INVALID_REQUEST', `a host named "${input.alias}" already exists`);
    const iso = this.iso();
    const { fingerprint } = await import('@sufox/ssh');
    const h: HostRecord = {
      id: crypto.randomUUID(),
      kind: 'ssh',
      alias: input.alias,
      hostname: input.hostname,
      port: input.port,
      sshUser: input.sshUser,
      hostKeys: input.hostKeys.map((k) => ({ type: k.type, key: k.key, fingerprint: fingerprint(k.key) })),
      identityFiles: input.identityFiles,
      certificateFiles: input.certificateFiles ?? [],
      identityAgent: input.identityAgent ?? 'env',
      environment: input.environment,
      mode: input.mode ?? 'password',
      enabled: true,
      verifiedAt: iso,
      credentialRef: null,
      credentialState: 'none',
      sudoPath: null,
      probe: null,
      execPolicy: 'approve',
      allowInterpreters: false,
      restrictedActions: null,
      remote: null,
      sourceAlias: input.sourceAlias ?? null,
      arx: null,
      createdAt: iso,
      updatedAt: iso,
    };
    await this.writeBinding(h);
    this.hosts.save(h);
    this.audit.append({
      type: 'host.registered',
      hostId: h.id,
      hostAlias: h.alias,
      details: { hostname: h.hostname, port: h.port, sshUser: h.sshUser, fingerprint: identityFingerprint(h.hostKeys), environment: h.environment, channel: ctx.channel },
    });
    this.emit('hosts', null);
    try {
      await this.adminProbeHost(h.id);
    } catch {
      // The host is registered; the probe result (or its failure) shows in the UI and can be repeated.
    }
    return this.adminHostView(this.hosts.byId(h.id) as HostRecord);
  }

  /**
   * Adds this computer as a host: commands run here, without SSH, and sudo gets the password the owner
   * stores for it. There is nothing to verify (no network between Sufox and sudo), so it is usable at once;
   * the probe says whether sudo here can be used safely. One per installation.
   */
  async adminRegisterLocal(input: { alias: string; environment: Environment }, ctx: AdminContext): Promise<AdminHostView> {
    this.requireUnlocked();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(input.alias)) throw new SufoxError('INVALID_REQUEST', 'invalid alias');
    if (this.hosts.byAlias(input.alias)) throw new SufoxError('INVALID_REQUEST', `a host named "${input.alias}" already exists`);
    const existing = this.hosts.list().find((h) => h.kind === 'local');
    if (existing) throw new SufoxError('INVALID_REQUEST', `this computer is already added as "${existing.alias}"`);
    const { hostname, userInfo } = await import('node:os');
    const user = userInfo().username;
    if (!/^[A-Za-z_][A-Za-z0-9_.-]*\$?$/.test(user)) throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'the name of this user is not one Sufox can use');
    const iso = this.iso();
    const h: HostRecord = {
      id: crypto.randomUUID(),
      kind: 'local',
      alias: input.alias,
      hostname:
        hostname()
          .replace(/[^A-Za-z0-9._-]/g, '')
          .slice(0, 253) || 'localhost',
      port: 0,
      sshUser: user,
      hostKeys: [],
      identityFiles: [],
      certificateFiles: [],
      identityAgent: 'none',
      environment: input.environment,
      mode: 'password',
      enabled: true,
      verifiedAt: iso,
      credentialRef: null,
      credentialState: 'none',
      sudoPath: null,
      probe: null,
      execPolicy: 'approve',
      allowInterpreters: false,
      restrictedActions: null,
      remote: null,
      sourceAlias: null,
      arx: null,
      createdAt: iso,
      updatedAt: iso,
    };
    await this.writeBinding(h);
    this.hosts.save(h);
    this.audit.append({ type: 'host.registered', hostId: h.id, hostAlias: h.alias, details: { local: true, user, environment: h.environment, channel: ctx.channel } });
    this.emit('hosts', null);
    try {
      await this.adminProbeHost(h.id);
    } catch {
      // shown in the UI, can be repeated
    }
    return this.adminHostView(this.needHost(h.id));
  }

  private needHost(id: string): HostRecord {
    const h = this.hosts.byId(id);
    if (!h) throw new SufoxError('HOST_NOT_FOUND', 'no such host');
    return h;
  }

  /** New identity for an existing host (address, user or keys changed): the human verifies it again. */
  async adminReverifyHost(id: string, input: Omit<RegisterHostInput, 'alias' | 'environment' | 'mode'>, ctx: AdminContext): Promise<AdminHostView> {
    this.requireUnlocked();
    const old = this.needHost(id);
    if (old.kind === 'local') throw new SufoxError('INVALID_REQUEST', 'this computer has no address or host key to verify');
    this.validateHostInput({ ...input, alias: old.alias, environment: old.environment });
    const { fingerprint } = await import('@sufox/ssh');
    const iso = this.iso();
    const next: HostRecord = {
      ...old,
      hostname: input.hostname,
      port: input.port,
      sshUser: input.sshUser,
      hostKeys: input.hostKeys.map((k) => ({ type: k.type, key: k.key, fingerprint: fingerprint(k.key) })),
      identityFiles: input.identityFiles,
      certificateFiles: input.certificateFiles ?? [],
      identityAgent: input.identityAgent ?? old.identityAgent,
      verifiedAt: iso,
      updatedAt: iso,
      probe: null,
      sudoPath: null,
      // A password is for one account on one server. A different endpoint or user must not inherit it silently.
      credentialState: old.credentialRef ? 'untested' : 'none',
    };
    await this.writeBinding(next);
    this.hosts.save(next);
    // Requests made for the old identity can no longer run; say so now instead of at execution.
    for (const r of this.requests.where("host_id = ? AND status = 'pending_approval'", [id])) this.cancel(r, 'the host was verified again with a different identity');
    this.permissions.revokeAll(iso, 'host_id = ?', [id]);
    this.audit.append({
      type: 'host.verified',
      hostId: id,
      hostAlias: next.alias,
      details: { hostname: next.hostname, port: next.port, sshUser: next.sshUser, fingerprint: identityFingerprint(next.hostKeys), channel: ctx.channel },
    });
    this.emit('hosts', null);
    try {
      await this.adminProbeHost(id);
    } catch {
      // shown in the UI
    }
    return this.adminHostView(this.needHost(id));
  }

  async adminUpdateHost(
    id: string,
    patch: Partial<Pick<HostRecord, 'environment' | 'enabled' | 'execPolicy' | 'allowInterpreters' | 'mode' | 'restrictedActions' | 'remote'>>,
    ctx: AdminContext,
  ): Promise<AdminHostView> {
    this.requireUnlocked();
    const old = this.needHost(id);
    const next: HostRecord = { ...old, updatedAt: this.iso() };
    if (patch.environment !== undefined) next.environment = patch.environment;
    if (patch.enabled !== undefined) next.enabled = patch.enabled;
    if (patch.execPolicy !== undefined) next.execPolicy = patch.execPolicy;
    if (patch.allowInterpreters !== undefined) next.allowInterpreters = patch.allowInterpreters;
    if (patch.mode !== undefined) {
      if (old.kind === 'local' && patch.mode !== 'password') throw new SufoxError('INVALID_REQUEST', 'this computer is used with its sudo password only');
      next.mode = patch.mode;
    }
    if (patch.restrictedActions !== undefined) {
      const actions = patch.restrictedActions;
      if (actions) {
        if (actions.length > 100) throw new SufoxError('INVALID_REQUEST', 'too many actions');
        for (const a of actions) {
          checkCommand({ argv: a, allowInterpreters: false, allowedActions: null });
          checkRestrictedAction(a);
        }
      }
      next.restrictedActions = actions;
    }
    if (patch.remote !== undefined) {
      if (patch.remote) {
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(patch.remote.audience)) throw new SufoxError('INVALID_REQUEST', 'invalid audience name');
        if (!/^\/[A-Za-z0-9._/-]+$/.test(patch.remote.gatePath)) throw new SufoxError('INVALID_REQUEST', 'invalid gate path');
        await this.signingKey(true);
      }
      next.remote = patch.remote;
    }
    const identityChanged = next.mode !== old.mode || canonicalJson(next.remote) !== canonicalJson(old.remote);
    if (identityChanged) {
      await this.writeBinding(next);
      for (const r of this.requests.where("host_id = ? AND status = 'pending_approval'", [id])) this.cancel(r, 'the access mode of the host changed');
      this.permissions.revokeAll(next.updatedAt, 'host_id = ?', [id]);
    }
    if (patch.environment !== undefined && patch.environment !== old.environment && !this.settings.permissions[patch.environment]) {
      this.permissions.revokeAll(next.updatedAt, 'host_id = ?', [id]);
    }
    this.hosts.save(next);
    this.audit.append({ type: 'host.updated', hostId: id, hostAlias: next.alias, details: { ...patch, channel: ctx.channel } });
    this.emit('hosts', null);
    return this.adminHostView(next);
  }

  async adminDeleteHost(id: string, ctx: AdminContext): Promise<void> {
    const h = this.needHost(id);
    const iso = this.iso();
    for (const r of this.requests.where("host_id = ? AND status IN ('pending_approval', 'approved')", [id])) this.cancel(r, 'the host was removed');
    this.permissions.revokeAll(iso, 'host_id = ?', [id]);
    if (h.credentialRef && !h.credentialRef.startsWith('arx:')) {
      try {
        await this.deps.vaults.delete(h.credentialRef);
      } catch {
        // an unreachable store keeps an orphan entry; the host record is gone either way
      }
    }
    try {
      await this.deps.vaults.delete(`${this.managedVaultId()}:${bindingLocator(id)}`);
    } catch {
      // same
    }
    this.hosts.delete(id);
    this.deps.db.query('DELETE FROM settings WHERE key = ?').run(`setup:${id}`);
    // Removed on purpose: the next sync must not bring it back.
    if (h.arx && !h.arx.missing) this.arxSetIgnored([...this.arxIgnored().filter((x) => x.itemId !== h.arx?.itemId), { itemId: h.arx.itemId, name: h.alias }]);
    this.audit.append({ type: 'host.deleted', hostId: id, hostAlias: h.alias, details: { channel: ctx.channel } });
    this.emit('hosts', null);
  }

  async adminProbeHost(id: string): Promise<AdminHostView> {
    const h = this.needHost(id);
    const probe = await this.deps.executor.probe(h);
    const next: HostRecord = { ...this.needHost(id), probe, sudoPath: probe.sudoRootOwned ? probe.sudoPath : null, updatedAt: this.iso() };
    const sudoPathChanged = next.sudoPath !== h.sudoPath;
    if (sudoPathChanged) await this.writeBinding(next);
    this.hosts.save(next);
    this.audit.append({ type: 'host.probed', hostId: id, hostAlias: h.alias, details: { problems: probe.problems.length, sudoAuth: probe.sudoAuth, sudoPath: probe.sudoPath } });
    this.emit('hosts', null);
    return this.adminHostView(next);
  }

  // -------------------------------------------------------------------------- admin: credentials

  private fileVault(): FileVault | null {
    try {
      const p = this.deps.vaults.provider('file');
      return p instanceof FileVault ? p : null;
    } catch {
      return null;
    }
  }

  private arxVault(): ArxVault | null {
    try {
      const p = this.deps.vaults.provider('arx');
      return p instanceof ArxVault ? p : null;
    } catch {
      return null;
    }
  }

  /** Stores a sudo password typed in the trusted UI. It goes into the chosen store and nowhere else. */
  async adminSetCredential(hostId: string, provider: 'keychain' | 'file', secret: string, ctx: AdminContext): Promise<AdminHostView> {
    this.requireUnlocked();
    const h = this.needHost(hostId);
    if (secret.length === 0 || secret.length > 1024) throw new SufoxError('INVALID_REQUEST', 'the password is empty or too long');
    if (/[\n\r\0]/.test(secret)) throw new SufoxError('INVALID_REQUEST', 'passwords with line breaks are not supported');
    const ref = `${provider}:host/${h.id}/${h.sshUser}/sudo`;
    const bytes = new TextEncoder().encode(secret);
    try {
      await this.deps.vaults.set(ref, bytes);
    } finally {
      bytes.fill(0);
    }
    if (h.credentialRef && h.credentialRef !== ref && !h.credentialRef.startsWith('arx:')) {
      try {
        await this.deps.vaults.delete(h.credentialRef);
      } catch {
        // the old entry stays behind in an unreachable store
      }
    }
    const next: HostRecord = { ...h, credentialRef: ref, credentialState: 'untested', updatedAt: this.iso() };
    await this.writeBinding(next);
    this.hosts.save(next);
    this.audit.append({ type: 'credential.set', hostId, hostAlias: h.alias, details: { provider, channel: ctx.channel } });
    this.emit('hosts', null);
    return this.adminHostView(next);
  }

  /** Links a host to an item in Arx instead of storing a copy of the password. */
  async adminLinkArx(hostId: string, itemId: string, field: string | null, ctx: AdminContext): Promise<AdminHostView> {
    this.requireUnlocked();
    const h = this.needHost(hostId);
    const arx = this.arxVault();
    if (!arx) throw new SufoxError('VAULT_UNAVAILABLE', 'Arx is not available');
    const locator = arxLocator(itemId, field);
    // Proves the item exists and has a value in that field, without keeping the value.
    const probe = await arx.get(locator);
    probe.fill(0);
    const next: HostRecord = { ...h, credentialRef: `arx:${locator}`, credentialState: 'untested', updatedAt: this.iso() };
    if (h.credentialRef && !h.credentialRef.startsWith('arx:')) {
      try {
        await this.deps.vaults.delete(h.credentialRef);
      } catch {
        // see above
      }
    }
    await this.writeBinding(next);
    this.hosts.save(next);
    this.audit.append({ type: 'credential.linked', hostId, hostAlias: h.alias, details: { provider: 'arx', field: field ?? 'password', channel: ctx.channel } });
    this.emit('hosts', null);
    return this.adminHostView(next);
  }

  async adminDeleteCredential(hostId: string, ctx: AdminContext): Promise<AdminHostView> {
    const h = this.needHost(hostId);
    if (h.credentialRef && !h.credentialRef.startsWith('arx:')) await this.deps.vaults.delete(h.credentialRef);
    const next: HostRecord = { ...h, credentialRef: null, credentialState: 'none', updatedAt: this.iso() };
    try {
      await this.writeBinding(next);
    } catch {
      // With the managed store locked the old binding stays and simply no longer matches: fails closed.
    }
    this.hosts.save(next);
    this.audit.append({ type: 'credential.deleted', hostId, hostAlias: h.alias, details: { channel: ctx.channel } });
    this.emit('hosts', null);
    return this.adminHostView(next);
  }

  /**
   * Checks the stored password against the host without running a command (`sudo -v`), and learns whether
   * sudo there shares cached credentials between unrelated processes. One failed attempt counts as one
   * failed login on the server, so this only runs when a human asks for it.
   */
  async adminTestCredential(hostId: string, ctx: AdminContext): Promise<{ ok: boolean; passwordNeeded: boolean; sharedCache: boolean; error: ErrorBody | null; host: AdminHostView }> {
    this.requireUnlocked();
    const h = this.needHost(hostId);
    if (h.mode !== 'password') throw new SufoxError('INVALID_REQUEST', 'this host does not use a stored password');
    await this.checkBinding(h);
    const ref = h.credentialRef;
    const opts = { timeoutMs: 30_000, maxOutputBytes: 4096 };
    const outcome = await this.deps.executor.run(h, { type: 'credential_test' }, ref ? { ...opts, secret: () => this.deps.vaults.get(ref) } : opts);
    const iso = this.iso();
    let ok = false;
    let sharedCache = false;
    let passwordNeeded = true;
    let error: ErrorBody | null = null;
    const fresh = this.needHost(hostId);
    if (outcome.kind === 'completed') {
      ok = true;
      sharedCache = outcome.flags.includes('TSGLOBAL');
      passwordNeeded = !outcome.flags.includes('NOAUTH');
      this.hosts.save({ ...fresh, credentialState: ref && passwordNeeded ? 'ok' : fresh.credentialState, updatedAt: iso });
    } else {
      error = outcome.error.toBody();
      if (outcome.error.code === 'AUTH_FAILED') this.hosts.save({ ...fresh, credentialState: 'suspect', updatedAt: iso });
    }
    this.audit.append({ type: 'credential.tested', hostId, hostAlias: h.alias, details: { ok, sharedCache, passwordNeeded, code: error?.code ?? null, channel: ctx.channel } });
    this.emit('hosts', null);
    return { ok, passwordNeeded, sharedCache, error, host: await this.adminHostView(this.needHost(hostId)) };
  }

  // ------------------------------------------------------------------------------- admin: vaults

  vaultStatuses(): Promise<VaultStatusView[]> {
    return this.deps.vaults.statuses();
  }

  async adminFileVaultInit(passphrase: string, ctx: AdminContext): Promise<void> {
    const v = this.fileVault();
    if (!v) throw new SufoxError('VAULT_UNAVAILABLE', 'the encrypted vault file is not available');
    await v.init(passphrase);
    this.audit.append({ type: 'vault.created', details: { vault: 'file', channel: ctx.channel } });
    this.emit('state', this.status());
  }

  async adminFileVaultUnlock(passphrase: string, ctx: AdminContext): Promise<void> {
    const v = this.fileVault();
    if (!v) throw new SufoxError('VAULT_UNAVAILABLE', 'the encrypted vault file is not available');
    await v.unlock(passphrase);
    v.autoLockMinutes = this.settings.fileVaultAutoLockMinutes;
    this.audit.append({ type: 'vault.unlocked', details: { vault: 'file', channel: ctx.channel } });
    this.emit('state', this.status());
  }

  async adminArxConfigure(config: { serverUrl: string; email: string } | null, ctx: AdminContext): Promise<void> {
    const arx = this.arxVault();
    if (!arx) throw new SufoxError('VAULT_UNAVAILABLE', 'Arx is not available');
    await arx.configure(config);
    this.settings.arx = arx.getConfig();
    this.settingsStore.save(this.settings);
    this.audit.append({ type: 'vault.configured', details: { vault: 'arx', server: this.settings.arx?.serverUrl ?? null, channel: ctx.channel } });
    this.emit('state', this.status());
  }

  async adminArxLogin(masterPassword: string, totp: string | undefined, ctx: AdminContext): Promise<void> {
    const arx = this.arxVault();
    if (!arx) throw new SufoxError('VAULT_UNAVAILABLE', 'Arx is not available');
    await arx.login(masterPassword, totp);
    this.audit.append({ type: 'vault.unlocked', details: { vault: 'arx', channel: ctx.channel } });
    this.emit('state', this.status());
    void this.syncArx('login').catch(() => {});
  }

  async adminArxSearch(query: string): Promise<ArxItemSummary[]> {
    const arx = this.arxVault();
    if (!arx) throw new SufoxError('VAULT_UNAVAILABLE', 'Arx is not available');
    return arx.search(query);
  }

  // ------------------------------------------------------------------------------ Arx: server sync

  private arxIgnored(): { itemId: string; name: string }[] {
    try {
      const raw = JSON.parse(this.settingsStore.getRaw(ARX_IGNORED_KEY) ?? '[]') as unknown;
      return Array.isArray(raw) ? raw.filter((x): x is { itemId: string; name: string } => typeof x?.itemId === 'string' && typeof x?.name === 'string') : [];
    } catch {
      return [];
    }
  }

  private arxSetIgnored(list: { itemId: string; name: string }[]): void {
    this.settingsStore.setRaw(ARX_IGNORED_KEY, JSON.stringify(list.slice(-500)));
  }

  arxSyncView(): ArxSyncView {
    const arx = this.arxVault();
    return {
      enabled: this.settings.arxSync.enabled,
      ready: !!arx?.getConfig() && arx.unlocked,
      running: this.arxRun !== null,
      ...structuredClone(this.arxLast),
      ignored: this.arxIgnored(),
    };
  }

  /**
   * Brings the hosts in line with the "server" items of Arx: a new item becomes a host linked to it, a
   * changed address or account is applied, a removed item disables its host. A host is verified without
   * the owner only when the item itself names the server's host key; otherwise it waits, unverified, for
   * the owner to compare the fingerprint. Runs every minute while Arx is unlocked, after signing in to Arx
   * and on request. Never more than one at a time.
   */
  async syncArx(trigger: 'timer' | 'login' | 'ui' | 'settings'): Promise<ArxSyncView> {
    const arx = this.arxVault();
    if (trigger !== 'ui' && (!this.settings.arxSync.enabled || !arx?.unlocked || this.locked)) return this.arxSyncView();
    if (this.arxRun) return this.arxRun;
    const run = (async () => {
      // Yield first, so `arxRun` is set before anything here can finish and clear it.
      await Promise.resolve();
      try {
        if (!arx?.getConfig()) throw new SufoxError('INVALID_REQUEST', 'Arx is not connected');
        if (!this.settings.arxSync.enabled) throw new SufoxError('INVALID_REQUEST', 'servers are not synced from Arx: turn it on in Settings');
        this.requireUnlocked();
        const list = await arx.serverItems();
        const notes: ArxSyncNote[] = [];
        for (const s of list.skipped ?? []) notes.push({ itemId: s.id, name: s.name || 'a server', tone: 'warn', text: `not added: ${s.why}` });
        if (list.undecryptable > 0) {
          notes.push({ itemId: '', name: 'Arx', tone: 'warn', text: `${list.undecryptable} item(s) could not be decrypted with this account's key, so they were skipped` });
        }
        if (list.servers.length === 0 && (list.skipped ?? []).length === 0) {
          const others = Object.entries(list.otherTypes ?? {})
            .map(([type, n]) => `${n} ${type}`)
            .join(', ');
          notes.push({
            itemId: '',
            name: 'Arx',
            tone: 'info',
            text: `no items of type "Server" in this Arx account${others ? ` (it has: ${others})` : ''}. Sufox picks up only Server items: add each server in Arx under «Серверы», or open a login and use "Use an Arx item" on the server here`,
          });
        }
        await this.applyArx(list.servers, new Set(list.unreadable), notes);
        this.deps.log?.(
          `arx sync (${trigger}): ${list.servers.length} server item(s), ${(list.skipped ?? []).length} skipped, ${list.undecryptable} undecryptable, other types ${JSON.stringify(list.otherTypes ?? {})}`,
        );
        this.arxLast = { at: this.iso(), error: null, servers: list.servers.length, notes };
      } catch (e) {
        this.arxLast = { ...this.arxLast, at: this.iso(), error: e instanceof SufoxError ? e.message : 'the sync failed' };
        this.deps.log?.(`arx sync (${trigger}) failed: ${e instanceof SufoxError ? e.code : 'error'}`);
        if (trigger === 'ui') throw e;
      } finally {
        this.arxRun = null;
        this.emit('hosts', null);
      }
      return this.arxSyncView();
    })();
    this.arxRun = run;
    return run;
  }

  private async applyArx(servers: ArxServerItem[], unreadable: Set<string>, notes: ArxSyncNote[]): Promise<void> {
    const ignored = new Set(this.arxIgnored().map((x) => x.itemId));
    const seen = new Set<string>();
    const probeAfter: string[] = [];
    for (const item of servers) {
      seen.add(item.id);
      const note = (tone: ArxSyncNote['tone'], text: string) => notes.push({ itemId: item.id, name: item.name || item.host, tone, text });
      try {
        const hosts = this.hosts.list();
        const linked = hosts.find((h) => h.arx?.itemId === item.id);
        if (linked) {
          if (await this.arxUpdate(linked, item, note)) probeAfter.push(linked.id);
          continue;
        }
        if (ignored.has(item.id)) continue;
        const ref = `arx:${item.id}`;
        const same = hosts.find(
          (h) => h.kind === 'ssh' && !h.arx && (h.credentialRef === ref || h.credentialRef?.startsWith(`${ref}/`) || (h.hostname.toLowerCase() === item.host.toLowerCase() && h.port === item.port)),
        );
        if (same) await this.arxAdopt(same, item, note);
        else {
          const id = await this.arxCreate(item, new Set(hosts.map((h) => h.alias)), note);
          if (id) probeAfter.push(id);
        }
      } catch (e) {
        note('danger', e instanceof SufoxError ? e.message : 'could not be applied');
      }
    }
    for (const h of this.hosts.list()) {
      if (!h.arx || seen.has(h.arx.itemId)) continue;
      if (unreadable.has(h.arx.itemId)) {
        notes.push({ itemId: h.arx.itemId, name: h.alias, tone: 'warn', text: 'its Arx item could not be read, so it was left as it is' });
        continue;
      }
      if (!h.arx.missing) this.arxMissing(h);
      notes.push({ itemId: h.arx.itemId, name: h.alias, tone: 'warn', text: 'removed from Arx: the server is disabled in Sufox. Restore the item in Arx, or remove the server here' });
    }
    // Hosts that became verified: learn what they run (where sudo is), as registering does, before the sync
    // reports them ready. A failed check shows on the host and can be repeated there.
    await Promise.allSettled(probeAfter.map((id) => this.adminProbeHost(id)));
  }

  private arxLinkOf(item: ArxServerItem, prev: ArxLink | null): ArxLink {
    return { itemId: item.id, host: item.host, port: item.port, username: item.username, environment: item.environment, missing: false, disabledBySync: prev?.disabledBySync ?? false };
  }

  /**
   * Keys to pin for the item, or `null` when the owner has to compare a fingerprint: keys written in full
   * in the item are pinned as they are; fingerprints alone are matched against what the server presents.
   */
  private async arxKeys(item: ArxServerItem, note: (tone: ArxSyncNote['tone'], text: string) => void): Promise<PinnedHostKey[] | null> {
    if (!arxHasKeyInfo(item)) return null;
    const full = arxFullKeys(item);
    if (full.length > 0) return full;
    const sig = `${item.host}:${item.port}:${item.hostKeyFingerprints.join(',')}`;
    const last = this.arxAttempts.get(item.id);
    if (last && last.sig === sig && this.now() - last.at < ARX_RETRY_MS) {
      note('warn', 'the host key in Arx could not be matched yet; Sufox tries again in a few minutes');
      return null;
    }
    this.arxAttempts.set(item.id, { sig, at: this.now() });
    let scanned: PinnedHostKey[];
    try {
      scanned = await this.deps.executor.scanKeys(item.host, item.port);
    } catch {
      note('warn', 'the server did not answer, so its key could not be compared with the one in Arx');
      return null;
    }
    const vouched = arxVouched(item, scanned);
    if (vouched.length === 0) {
      note('danger', 'the server presents a host key that differs from the one in Arx. Sufox does not connect to it. Check the key in Arx and on the server');
      return null;
    }
    this.arxAttempts.delete(item.id);
    return vouched;
  }

  private arxValid(item: ArxServerItem): string | null {
    if (!/^(?!-)[A-Za-z0-9._:%-]{1,253}$/.test(item.host)) return 'the address in Arx is not a host name or IP address Sufox accepts';
    if (!/^[A-Za-z_][A-Za-z0-9_.-]*\$?$/.test(item.username)) return 'the account name in Arx is not a valid user name';
    return null;
  }

  private async arxCreate(item: ArxServerItem, taken: Set<string>, note: (tone: ArxSyncNote['tone'], text: string) => void): Promise<string | null> {
    const invalid = this.arxValid(item);
    if (invalid) {
      note('danger', invalid);
      return null;
    }
    const iso = this.iso();
    const keys = await this.arxKeys(item, note);
    const opts = this.settings.arxSync;
    const environment = arxEnvironment(item.environment) ?? opts.environment;
    if (item.environment && !arxEnvironment(item.environment)) note('warn', `the environment "${plainText(item.environment, 32)}" in Arx is not one Sufox knows; ${environment} is used`);
    const h: HostRecord = {
      id: crypto.randomUUID(),
      kind: 'ssh',
      alias: arxAlias(item, taken),
      hostname: item.host,
      port: item.port,
      sshUser: item.username,
      hostKeys: keys ?? [],
      identityFiles: opts.identityFile ? [opts.identityFile] : [],
      certificateFiles: [],
      identityAgent: 'env',
      environment,
      mode: 'password',
      enabled: true,
      verifiedAt: keys ? iso : null,
      credentialRef: item.hasPassword ? `arx:${arxLocator(item.id)}` : null,
      credentialState: item.hasPassword ? 'untested' : 'none',
      sudoPath: null,
      probe: null,
      execPolicy: 'approve',
      allowInterpreters: false,
      restrictedActions: null,
      remote: null,
      sourceAlias: null,
      arx: this.arxLinkOf(item, null),
      createdAt: iso,
      updatedAt: iso,
    };
    if (keys) {
      try {
        await this.writeBinding(h);
      } catch {
        h.verifiedAt = null;
        note('warn', "Sufox's own store is locked, so the server could not be verified; unlock it and sync again");
      }
    }
    this.hosts.save(h);
    this.audit.append({
      type: 'host.registered',
      hostId: h.id,
      hostAlias: h.alias,
      details: {
        hostname: h.hostname,
        port: h.port,
        sshUser: h.sshUser,
        fingerprint: h.verifiedAt ? identityFingerprint(h.hostKeys) : null,
        environment: h.environment,
        source: 'arx',
        verified: h.verifiedAt !== null,
        channel: 'arx-sync',
      },
    });
    if (!h.verifiedAt) note('info', `added as ${h.alias}: compare its fingerprint to start using it`);
    if (!item.hasPassword) note('info', `added as ${h.alias} without a sudo password: the item in Arx has none`);
    return h.verifiedAt ? h.id : null;
  }

  /** A host added before (by hand or from the SSH config) that is this item: link it, change nothing else. */
  private async arxAdopt(h: HostRecord, item: ArxServerItem, note: (tone: ArxSyncNote['tone'], text: string) => void): Promise<void> {
    if (h.verifiedAt) {
      try {
        await this.checkBinding(h);
      } catch {
        note('warn', `${h.alias} has the same address but its settings changed outside Sufox; verify it again to link it to Arx`);
        return;
      }
    }
    const next: HostRecord = { ...h, arx: this.arxLinkOf(item, null), updatedAt: this.iso() };
    // The password from Arx only where none is set and the account is the one the item is for.
    const takePassword = h.mode === 'password' && h.credentialRef === null && h.sshUser === item.username && item.hasPassword;
    if (takePassword) {
      next.credentialRef = `arx:${arxLocator(item.id)}`;
      next.credentialState = 'untested';
    }
    if (h.verifiedAt) await this.writeBinding(next);
    this.hosts.save(next);
    this.audit.append({ type: 'host.updated', hostId: h.id, hostAlias: h.alias, details: { arx: 'linked', password: takePassword, channel: 'arx-sync' } });
    note('info', `linked to ${h.alias}, which was already in Sufox${takePassword ? '; its sudo password now comes from Arx' : ''}`);
  }

  /** Applies what changed in Arx since the last sync. Returns whether the host became verified. */
  private async arxUpdate(h: HostRecord, item: ArxServerItem, note: (tone: ArxSyncNote['tone'], text: string) => void): Promise<boolean> {
    const link = h.arx as ArxLink;
    const next: HostRecord = { ...h, arx: this.arxLinkOf(item, link) };
    const reasons: string[] = [];
    let identity = false;
    let verified = false;
    if (link.missing) {
      reasons.push('back in Arx');
      if (link.disabledBySync && !h.enabled) next.enabled = true;
      next.arx = { ...(next.arx as ArxLink), disabledBySync: false };
    }
    if (h.verifiedAt) {
      try {
        await this.checkBinding(h);
      } catch {
        note('danger', `${h.alias} changed outside Sufox; verify it again. Changes from Arx are not applied until then`);
        if (reasons.length > 0) this.hosts.save({ ...next, updatedAt: this.iso() });
        return false;
      }
    }
    const env = arxEnvironment(item.environment);
    if (item.environment !== link.environment && env && env !== h.environment) {
      next.environment = env;
      reasons.push(`environment ${env}`);
      if (!this.settings.permissions[env]) this.permissions.revokeAll(this.iso(), 'host_id = ?', [h.id]);
    }
    const moved = item.host.toLowerCase() !== link.host.toLowerCase() || item.port !== link.port;
    if (moved) {
      if (h.hostname.toLowerCase() === link.host.toLowerCase() && h.port === link.port) {
        const invalid = this.arxValid(item);
        if (invalid) {
          note('danger', invalid);
          return false;
        }
        next.hostname = item.host;
        next.port = item.port;
        next.hostKeys = [];
        next.verifiedAt = null;
        next.probe = null;
        next.sudoPath = null;
        identity = true;
        reasons.push(`address ${item.host}:${item.port}`);
      } else {
        note('warn', `the address changed in Arx, but ${h.alias} was pointed elsewhere in Sufox; left as it is`);
      }
    }
    if (item.username !== link.username && h.sshUser === link.username) {
      // The host still logs in as the account of the item (not as an account Sufox set up for itself).
      if (!/^[A-Za-z_][A-Za-z0-9_.-]*\$?$/.test(item.username)) {
        note('danger', 'the account name in Arx is not a valid user name');
        return false;
      }
      next.sshUser = item.username;
      if (next.credentialRef) next.credentialState = 'untested';
      identity = true;
      reasons.push(`account ${item.username}`);
    }
    if (!next.verifiedAt) {
      // Unverified: the item may now carry the host key, or the address just changed.
      const ref = next.credentialRef;
      const ownPassword = ref === null || ref === `arx:${item.id}` || ref.startsWith(`arx:${item.id}/`);
      const keys = ownPassword ? await this.arxKeys(item, note) : null;
      if (keys) {
        next.hostKeys = keys;
        next.verifiedAt = this.iso();
        identity = true;
        verified = true;
        reasons.push('verified with the host key from Arx');
      } else if (!arxHasKeyInfo(item)) {
        note('info', `${h.alias} waits for you to compare its fingerprint`);
      } else if (!ownPassword) {
        note('warn', `${h.alias} uses a password from elsewhere; verify it yourself`);
      }
    }
    if (identity) {
      if (next.verifiedAt) {
        try {
          await this.writeBinding(next);
        } catch {
          next.verifiedAt = null;
          verified = false;
          note('warn', "Sufox's own store is locked, so the server could not be verified; unlock it and sync again");
        }
      }
      const why = moved ? 'the server moved in Arx' : 'the account changed in Arx';
      for (const r of this.requests.where("host_id = ? AND status = 'pending_approval'", [h.id])) this.cancel(r, why);
      this.permissions.revokeAll(this.iso(), 'host_id = ?', [h.id]);
    }
    if (canonicalJson(next) === canonicalJson(h)) return false;
    next.updatedAt = this.iso();
    this.hosts.save(next);
    if (reasons.length > 0) {
      this.audit.append({
        type: verified ? 'host.verified' : 'host.updated',
        hostId: h.id,
        hostAlias: h.alias,
        details: {
          arx: reasons.join('; '),
          hostname: next.hostname,
          port: next.port,
          sshUser: next.sshUser,
          ...(verified ? { fingerprint: identityFingerprint(next.hostKeys) } : {}),
          channel: 'arx-sync',
        },
      });
      note('info', `${h.alias}: ${reasons.join('; ')}`);
    }
    if (moved && !next.verifiedAt) note('warn', `${h.alias} moved: compare the fingerprint of the new address to use it again`);
    return verified;
  }

  /** The item is gone from Arx: the host stops being used, and stays for the owner to decide. */
  private arxMissing(h: HostRecord): void {
    const iso = this.iso();
    const next: HostRecord = { ...h, enabled: false, arx: { ...(h.arx as ArxLink), missing: true, disabledBySync: h.enabled }, updatedAt: iso };
    for (const r of this.requests.where("host_id = ? AND status = 'pending_approval'", [h.id])) this.cancel(r, 'the server was removed from Arx');
    this.permissions.revokeAll(iso, 'host_id = ?', [h.id]);
    this.hosts.save(next);
    this.audit.append({ type: 'host.updated', hostId: h.id, hostAlias: h.alias, details: { arx: 'removed from Arx', enabled: false, channel: 'arx-sync' } });
  }

  async adminArxSync(): Promise<ArxSyncView> {
    return this.syncArx('ui');
  }

  /** Lets the sync add a host for an item again after its host was removed. */
  async adminArxRestore(itemId: string, ctx: AdminContext): Promise<ArxSyncView> {
    this.arxSetIgnored(this.arxIgnored().filter((x) => x.itemId !== itemId));
    this.audit.append({ type: 'settings.changed', details: { arxRestore: itemId, channel: ctx.channel } });
    return this.syncArx('settings');
  }

  adminArxSyncSettings(patch: Partial<Settings['arxSync']>, ctx: AdminContext): Settings {
    this.requireUnlocked();
    const next = { ...this.settings.arxSync };
    if (patch.enabled !== undefined) next.enabled = patch.enabled === true;
    if (patch.environment !== undefined) {
      if (!['development', 'staging', 'production', 'other'].includes(patch.environment)) throw new SufoxError('INVALID_REQUEST', 'invalid environment');
      next.environment = patch.environment;
    }
    if (patch.identityFile !== undefined) {
      const f = patch.identityFile?.trim() || null;
      if (f !== null && (!f.startsWith('/') || /[\0\n\r]/.test(f))) throw new SufoxError('INVALID_REQUEST', 'the key file must be an absolute path');
      next.identityFile = f;
    }
    this.settings = { ...this.settings, arxSync: next };
    this.settingsStore.save(this.settings);
    this.audit.append({ type: 'settings.changed', details: { arxSync: next, channel: ctx.channel } });
    this.emit('state', this.status());
    if (next.enabled) void this.syncArx('settings').catch(() => {});
    return this.getSettings();
  }

  async adminLockVault(id: string, ctx: AdminContext): Promise<void> {
    await this.deps.vaults.provider(id).lock();
    this.audit.append({ type: 'vault.locked', details: { vault: id, channel: ctx.channel } });
    this.emit('state', this.status());
  }

  /**
   * Moves what Sufox itself keeps (host bindings, the grant signing key) to another store and makes that
   * store the managed one. Both stores must be unlocked.
   */
  async adminSetManagedVault(target: 'keychain' | 'file', ctx: AdminContext): Promise<void> {
    this.requireUnlocked();
    const from = this.managedVaultId();
    if (from === target) return;
    const locators = [SIGNING_KEY_LOCATOR, ...this.hosts.list().map((h) => bindingLocator(h.id))];
    const moved: string[] = [];
    for (const loc of locators) {
      let value: Uint8Array;
      try {
        value = await this.deps.vaults.get(`${from}:${loc}`);
      } catch (e) {
        if (e instanceof SufoxError && e.code === 'CREDENTIAL_MISSING') continue;
        throw e;
      }
      try {
        await this.deps.vaults.set(`${target}:${loc}`, value);
        moved.push(loc);
      } finally {
        value.fill(0);
      }
    }
    this.settings.managedVault = target;
    this.settingsStore.save(this.settings);
    for (const loc of moved) {
      try {
        await this.deps.vaults.delete(`${from}:${loc}`);
      } catch {
        // a leftover copy in the old store is harmless: nothing reads it any more
      }
    }
    this.audit.append({ type: 'settings.changed', details: { managedVault: target, channel: ctx.channel } });
    this.emit('state', this.status());
  }

  adminUpdateSettings(patch: Partial<Omit<Settings, 'managedVault' | 'arx' | 'arxSync'>>, ctx: AdminContext): Settings {
    this.requireUnlocked();
    const next = { ...this.settings };
    if (patch.approvalTimeoutSec !== undefined) {
      if (!(patch.approvalTimeoutSec >= 30 && patch.approvalTimeoutSec <= 3600)) throw new SufoxError('INVALID_REQUEST', 'approval timeout: 30–3600 seconds');
      next.approvalTimeoutSec = Math.floor(patch.approvalTimeoutSec);
    }
    if (patch.commandTimeoutSec !== undefined) {
      if (!(patch.commandTimeoutSec >= 5 && patch.commandTimeoutSec <= 3600)) throw new SufoxError('INVALID_REQUEST', 'command timeout: 5–3600 seconds');
      next.commandTimeoutSec = Math.floor(patch.commandTimeoutSec);
    }
    if (patch.osAuth !== undefined) {
      if (!['never', 'critical', 'production', 'always'].includes(patch.osAuth)) throw new SufoxError('INVALID_REQUEST', 'invalid OS confirmation policy');
      next.osAuth = patch.osAuth;
    }
    if (patch.permissions !== undefined) next.permissions = { ...next.permissions, ...patch.permissions };
    if (patch.auditRetentionDays !== undefined) {
      if (!(patch.auditRetentionDays >= 1 && patch.auditRetentionDays <= 3650)) throw new SufoxError('INVALID_REQUEST', 'audit retention: 1–3650 days');
      next.auditRetentionDays = Math.floor(patch.auditRetentionDays);
    }
    if (patch.notifications !== undefined) next.notifications = patch.notifications === true;
    if (patch.fileVaultAutoLockMinutes !== undefined) {
      if (!(patch.fileVaultAutoLockMinutes >= 0 && patch.fileVaultAutoLockMinutes <= 1440)) throw new SufoxError('INVALID_REQUEST', 'auto-lock: 0–1440 minutes');
      next.fileVaultAutoLockMinutes = Math.floor(patch.fileVaultAutoLockMinutes);
      const file = this.fileVault();
      if (file) file.autoLockMinutes = next.fileVaultAutoLockMinutes;
    }
    // Turning permissions off for an environment ends the ones that exist there.
    for (const env of Object.keys(next.permissions) as Environment[]) {
      if (this.settings.permissions[env] && !next.permissions[env]) {
        for (const h of this.hosts.list().filter((x) => x.environment === env)) this.permissions.revokeAll(this.iso(), 'host_id = ?', [h.id]);
      }
    }
    this.settings = next;
    this.settingsStore.save(next);
    this.audit.append({ type: 'settings.changed', details: { ...patch, channel: ctx.channel } });
    this.emit('state', this.status());
    return this.getSettings();
  }

  // ---------------------------------------------------------------------------- admin: file preview

  /**
   * Reads the current content of the file a `file_write` wants to replace, so the approver can see the
   * difference. The unprivileged read is tried first; reading as root is a privileged action of its own
   * and happens only when the approver asks for it here.
   */
  async adminFilePreview(
    requestId: string,
    privileged: boolean,
    ctx: AdminContext,
  ): Promise<{ state: 'existing' | 'new' | 'unreadable' | 'not_text' | 'error'; content: string | null; sha256: string | null; error: ErrorBody | null }> {
    this.requireUnlocked();
    const r = this.requests.get(requestId);
    if (r?.kind !== 'file_write' || !r.spec.file) throw new SufoxError('NOT_FOUND', 'no such file request');
    const h = this.needHost(r.hostId);
    const path = r.spec.file.path;
    // `cat` of a missing file and of an unreadable file both fail; `test` tells them apart without output.
    const argv = ['sh', '-c', 'if [ -e "$1" ] || [ -L "$1" ]; then if [ -f "$1" ] && [ ! -L "$1" ]; then cat -- "$1"; else exit 73; fi; else exit 72; fi', 'sufox-preview', path];
    const opts = { timeoutMs: 20_000, maxOutputBytes: LIMITS.maxFileBytes + 1 };
    let outcome: Outcome;
    if (!privileged) {
      outcome = await this.deps.executor.run(h, { type: 'exec', argv }, opts);
    } else {
      await this.checkBinding(h);
      const ref = h.credentialRef;
      const auth = h.mode === 'password' ? 'pw' : 'none';
      const op: Operation = { type: 'sudo', argv, runAs: 'root', auth };
      outcome = await this.deps.executor.run(h, op, h.mode === 'password' && ref ? { ...opts, secret: () => this.deps.vaults.get(ref) } : opts);
      this.auditRequest('file.previewed', r, { privileged: true, channel: ctx.channel });
    }
    if (outcome.kind !== 'completed') return { state: 'error', content: null, sha256: null, error: outcome.error.toBody() };
    if (outcome.exitCode === 72) return { state: 'new', content: null, sha256: null, error: null };
    if (outcome.exitCode === 73) {
      return { state: 'error', content: null, sha256: null, error: { code: 'INVALID_REQUEST', message: 'the path exists but is a symlink or not a regular file' } };
    }
    if (outcome.exitCode !== 0) return { state: 'unreadable', content: null, sha256: null, error: null };
    if (outcome.truncated || outcome.stdout.includes('\0') || outcome.stdout.includes('�')) return { state: 'not_text', content: null, sha256: null, error: null };
    return { state: 'existing', content: outcome.stdout, sha256: sha256Hex(new TextEncoder().encode(outcome.stdout)), error: null };
  }

  // ------------------------------------------------------------------- admin: restricted and remote

  /** The grant signing key's public half, for installing Sufox Remote on a server. */
  async adminRemotePublicKey(): Promise<{ keyId: string; publicKey: string }> {
    this.requireUnlocked();
    const key = await this.signingKey(true);
    return { keyId: key.keyId, publicKey: key.publicKey };
  }

  /**
   * Creates the SSH key that only Sufox uses for a host (Restricted Access Mode and Sufox Remote). The host
   * keeps its current login until the server accepts the new one: see `adoptServiceAccount`.
   */
  async adminGenerateHostKey(hostId: string, ctx: AdminContext): Promise<{ publicKey: string; path: string }> {
    this.requireUnlocked();
    const h = this.needHost(hostId);
    const path = this.dedicatedKeyPath(h);
    const publicKey = await this.deps.executor.generateKey(path, `sufox-${h.alias}`);
    this.audit.append({ type: 'host.key_generated', hostId, hostAlias: h.alias, details: { channel: ctx.channel } });
    return { publicKey, path };
  }

  private dedicatedKeyPath(h: HostRecord): string {
    return `${this.deps.keysDir}/${h.id}`;
  }

  private setupMemory(hostId: string): { serviceUser: string; adminUser: string; identity: SetupIdentity } | null {
    try {
      const raw = this.settingsStore.getRaw(`setup:${hostId}`);
      const v = raw ? (JSON.parse(raw) as { serviceUser?: unknown; adminUser?: unknown; identity?: SetupIdentity }) : null;
      if (!v || typeof v.serviceUser !== 'string' || typeof v.adminUser !== 'string' || !v.identity) return null;
      return { serviceUser: v.serviceUser, adminUser: v.adminUser, identity: v.identity };
    } catch {
      return null;
    }
  }

  private ownKeyFiles(): string[] {
    const dir = join(this.deps.homeDir ?? homedir(), '.ssh');
    return ['id_ed25519', 'id_ecdsa', 'id_rsa'].map((n) => join(dir, n)).filter((p) => existsSync(p));
  }

  /** True once the host logs in with Sufox's own key as the account that setup created. */
  private adopted(h: HostRecord): boolean {
    return h.identityFiles.length === 1 && h.identityFiles[0] === this.dedicatedKeyPath(h) && this.setupMemory(h.id)?.serviceUser === h.sshUser;
  }

  private setupMode(h: HostRecord): void {
    if (h.mode === 'restricted') {
      if (!h.restrictedActions?.length) throw new SufoxError('INVALID_REQUEST', 'add at least one allowed command first');
    } else if (h.mode === 'remote') {
      if (!h.remote) throw new SufoxError('INVALID_REQUEST', 'save the server identifier and the gate path first');
    } else throw new SufoxError('INVALID_REQUEST', 'this host uses a stored password; there is nothing to install on the server');
  }

  /** Defaults for the "Set up the server" form. */
  adminSetupOptions(hostId: string): SetupOptionsView {
    const h = this.needHost(hostId);
    const memory = this.setupMemory(hostId);
    const adopted = this.adopted(h);
    // A host that still uses the login it was registered with can lend exactly that login.
    const currentUsable = !h.identityFiles.includes(this.dedicatedKeyPath(h));
    const identities: SetupOptionsView['identities'] = [];
    if (currentUsable) identities.push({ identity: { kind: 'current' }, label: 'The login this server uses now' });
    const own = this.ownKeyFiles();
    identities.push({ identity: { kind: 'own' }, label: own.length ? `Your SSH agent and ${own.map((p) => `~/.ssh/${p.split('/').pop()}`).join(', ')}` : 'Your SSH agent' });
    const remembered = memory?.identity.kind === 'file' ? memory.identity : null;
    if (remembered) identities.push({ identity: remembered, label: remembered.path });
    const pick = memory && (memory.identity.kind !== 'current' || currentUsable) ? memory.identity : currentUsable ? ({ kind: 'current' } as const) : ({ kind: 'own' } as const);
    const platforms: string[] = [];
    for (const arch of ['x64', 'arm64'] as const)
      for (const libc of ['glibc', 'musl'] as const) if (this.deps.gateBinary?.(arch, libc)) platforms.push(`linux-${arch}${libc === 'musl' ? '-musl' : ''}`);
    return {
      mode: h.mode,
      adopted,
      serviceUser: adopted ? h.sshUser : (memory?.serviceUser ?? 'sufox'),
      adminUser: memory?.adminUser ?? (adopted ? '' : h.sshUser),
      identity: pick,
      identities,
      storedPassword: h.credentialRef !== null,
      gatePlatforms: platforms,
    };
  }

  /** The script the owner runs as root on the server to set up the host's password-less mode. */
  async adminSetupScript(hostId: string, serviceUser?: string): Promise<{ mode: AccessMode; script: string; dedicatedKey: boolean; serviceUser: string }> {
    this.requireUnlocked();
    const h = this.needHost(hostId);
    this.setupMode(h);
    const user = serviceUser ?? h.sshUser;
    return { mode: h.mode, dedicatedKey: true, serviceUser: user, script: await this.setupScriptFor(h, user) };
  }

  private async setupScriptFor(h: HostRecord, user: string, gateSha256?: string): Promise<string> {
    const publicKey = await this.deps.executor.generateKey(this.dedicatedKeyPath(h), `sufox-${h.alias}`);
    if (h.mode === 'restricted') return restrictedSetupScript({ alias: h.alias, user, publicKey, actions: h.restrictedActions ?? [] });
    if (!h.remote) throw new SufoxError('INVALID_REQUEST', 'save the server identifier and the gate path first');
    const key = await this.signingKey(true);
    return remoteSetupScript({
      alias: h.alias,
      user,
      audience: h.remote.audience,
      gatePath: h.remote.gatePath,
      publicKey,
      signingKey: { keyId: key.keyId, publicKey: key.publicKey },
      ...(gateSha256 ? { gateSha256 } : {}),
    });
  }

  /**
   * Checks that the server accepts Sufox's own key for `serviceUser` and does what the mode promises, then
   * switches the host to that login. The record changes only after the check passed.
   */
  private async adoptServiceAccount(id: string, serviceUser: string): Promise<{ ok: boolean; message: string }> {
    const old = this.needHost(id);
    const next: HostRecord = { ...old, sshUser: serviceUser, identityFiles: [this.dedicatedKeyPath(old)], certificateFiles: [], identityAgent: 'none', updatedAt: this.iso() };
    try {
      if (old.mode === 'restricted') {
        const probe = await this.deps.executor.probe(next);
        if (probe.problems.length) return { ok: false, message: `The new account logs in, but: ${probe.problems[0]}` };
        next.probe = probe;
        next.sudoPath = probe.sudoRootOwned ? probe.sudoPath : null;
      } else {
        if (!old.remote) return { ok: false, message: 'Sufox Remote is not configured for this host.' };
        // The whole chain at once: key, forced command, sudoers rule, trusted signing key, audience.
        const key = await this.signingKey(false);
        const nowSec = Math.floor(this.now() / 1000);
        const grant: Grant = {
          v: 1,
          aud: old.remote.audience,
          iat: nowSec,
          exp: nowSec + 60,
          nonce: crypto.randomUUID().replaceAll('-', ''),
          rid: `setup-${id}`.slice(0, 64),
          runAs: 'root',
          argv: ['true'],
          timeoutSec: 20,
        };
        const line = new TextEncoder().encode(`${JSON.stringify(signGrant(grant, key))}\n`);
        const out = await this.deps.executor.run(next, { type: 'remote', gatePath: old.remote.gatePath, grantLine: line, nonce: grant.nonce }, { timeoutMs: 30_000, maxOutputBytes: 4096 });
        const policyOnly = out.kind !== 'completed' && out.error.code === 'GRANT_REJECTED' && out.error.details?.reason === 'POLICY';
        if (out.kind !== 'completed' && !policyOnly) return { ok: false, message: `The gate on the server did not accept a test permit: ${out.error.message}` };
        if (out.kind === 'completed' && out.exitCode !== 0) return { ok: false, message: `The gate ran the test command but it failed with status ${out.exitCode}.` };
        next.probe = null;
        next.sudoPath = null;
      }
    } catch (e) {
      return { ok: false, message: e instanceof SufoxError ? e.message : 'The server could not be reached with the new account.' };
    }
    await this.writeBinding(next);
    for (const r of this.requests.where("host_id = ? AND status = 'pending_approval'", [id])) this.cancel(r, 'the login of the host changed');
    this.permissions.revokeAll(next.updatedAt, 'host_id = ?', [id]);
    this.hosts.save(next);
    this.emit('hosts', null);
    return { ok: true, message: '' };
  }

  private rememberSetup(hostId: string, serviceUser: string, adminUser: string, identity: SetupIdentity): void {
    this.settingsStore.setRaw(`setup:${hostId}`, JSON.stringify({ serviceUser, adminUser, identity }));
    this.emit('hosts', null);
  }

  /** After the owner ran the script by hand: verify and switch to the account it created. */
  async adminAdoptSetup(input: { id: string; serviceUser: string }, ctx: AdminContext): Promise<SetupResult> {
    this.requireUnlocked();
    const h = this.needHost(input.id);
    this.setupMode(h);
    if (!SERVICE_USER.test(input.serviceUser) || input.serviceUser === 'root') throw new SufoxError('INVALID_REQUEST', 'invalid account name for Sufox');
    const memory = this.setupMemory(h.id);
    const res = await this.adoptServiceAccount(h.id, input.serviceUser);
    if (res.ok) this.rememberSetup(h.id, input.serviceUser, memory?.adminUser ?? (h.sshUser === input.serviceUser ? '' : h.sshUser), memory?.identity ?? { kind: 'own' });
    this.audit.append({
      type: 'host.setup',
      hostId: h.id,
      hostAlias: h.alias,
      details: { ok: res.ok, how: 'by hand', mode: h.mode, serviceUser: input.serviceUser, stage: res.ok ? 'done' : 'verify', channel: ctx.channel },
    });
    return {
      ok: res.ok,
      stage: res.ok ? 'done' : 'verify',
      message: res.ok ? `Sufox now logs in as ${input.serviceUser} with its own key.` : res.message,
      output: '',
      host: await this.adminHostView(this.needHost(h.id)),
    };
  }

  private readonly setupRunning = new Set<string>();

  /**
   * One-time server setup on the owner's behalf: logs in with a login the owner lends for this run,
   * installs the account, key and sudo rule (and the gate program for Sufox Remote) as root, then switches
   * the host to the new account. Only the admin channel can ask for this; the sudo password, if one is
   * typed, is used for this run and not stored.
   */
  async adminRunSetup(input: { id: string; serviceUser: string; adminUser: string; identity: SetupIdentity; sudoPassword?: string }, ctx: AdminContext): Promise<SetupResult> {
    this.requireUnlocked();
    const h = this.needHost(input.id);
    this.setupMode(h);
    const { serviceUser, adminUser, identity } = input;
    if (!SERVICE_USER.test(serviceUser) || serviceUser === 'root')
      throw new SufoxError('INVALID_REQUEST', 'the account for Sufox must be a new name such as "sufox": lowercase letters, digits, "-" or "_", and not root');
    checkRunAs(adminUser);
    if (adminUser === serviceUser) throw new SufoxError('INVALID_REQUEST', 'the account for Sufox must differ from the login you set the server up with');
    let login: HostRecord;
    if (identity.kind === 'current') {
      if (h.identityFiles.includes(this.dedicatedKeyPath(h))) throw new SufoxError('INVALID_REQUEST', 'this host no longer has the login it was added with; choose your own SSH keys');
      login = { ...h, sshUser: adminUser, sudoPath: null };
    } else if (identity.kind === 'own') {
      login = { ...h, sshUser: adminUser, identityFiles: this.ownKeyFiles(), certificateFiles: [], identityAgent: 'env', sudoPath: null };
    } else {
      if (!identity.path.startsWith('/') || identity.path.includes('\0') || !existsSync(identity.path)) throw new SufoxError('INVALID_REQUEST', 'the key file was not found; give its full path');
      login = { ...h, sshUser: adminUser, identityFiles: [identity.path], certificateFiles: [], identityAgent: 'env', sudoPath: null };
    }
    if (this.setupRunning.has(h.id)) throw new SufoxError('INVALID_REQUEST', 'setup is already running for this host');
    this.setupRunning.add(h.id);
    const done = async (ok: boolean, stage: SetupResult['stage'], message: string, output = ''): Promise<SetupResult> => {
      this.audit.append({ type: 'host.setup', hostId: h.id, hostAlias: h.alias, details: { ok, how: 'by Sufox', mode: h.mode, adminUser, serviceUser, stage, channel: ctx.channel } });
      return { ok, stage, message, output: output.length > 6000 ? `…${output.slice(-6000)}` : output, host: await this.adminHostView(this.needHost(h.id)) };
    };
    const text = (e: unknown) => (e instanceof SufoxError ? e.message : 'unexpected error');
    try {
      // 1. Log in as the owner and see what kind of account it is.
      let probe: ProbeResult;
      try {
        probe = await this.deps.executor.probe(login);
      } catch (e) {
        return await done(false, 'connect', `Could not log in as ${adminUser}: ${text(e)}`);
      }
      const isRoot = probe.remoteUid === 0;
      if (!probe.quotingOk || (probe.os && probe.os !== 'Linux')) return await done(false, 'connect', probe.problems[0] ?? 'This server cannot be set up by Sufox.');
      if (!isRoot && !(probe.sudoPath && probe.sudoRootOwned)) return await done(false, 'connect', `${adminUser} is not root and no usable sudo was found on the server.`);
      if (!isRoot && probe.sudoAuth === 'denied') return await done(false, 'connect', `${adminUser} is not allowed to use sudo on the server.`);
      if (!isRoot && probe.sudoAuth === 'tty') return await done(false, 'connect', 'sudo on the server requires a terminal (requiretty); run the script by hand instead.');
      login = { ...login, sudoPath: isRoot ? null : probe.sudoPath };

      const typed = input.sudoPassword;
      const ref = h.credentialRef;
      const secret = typed ? async () => new TextEncoder().encode(typed) : ref && !this.adopted(h) ? () => this.deps.vaults.get(ref) : null;
      if (!isRoot && probe.sudoAuth === 'password' && !secret) return await done(false, 'connect', `sudo asks ${adminUser} for a password: type it in the form. It is used once and not stored.`);
      const plain = (argv: string[], timeoutMs = 30_000) => this.deps.executor.run(login, { type: 'exec', argv }, { timeoutMs, maxOutputBytes: 64 * 1024 });
      const asRoot = (argv: string[], timeoutMs: number) => {
        const opts = { timeoutMs, maxOutputBytes: 64 * 1024 };
        if (isRoot) return this.deps.executor.run(login, { type: 'exec', argv }, opts);
        return this.deps.executor.run(login, { type: 'sudo', argv, runAs: 'root', auth: secret ? 'pw' : 'none' }, secret ? { ...opts, secret } : opts);
      };

      // 2. Sufox Remote: bring the gate program for this server's platform.
      let uploaded: { dir: string; path: string; sha256: string } | null = null;
      if (h.mode === 'remote') {
        const facts = await plain([
          '/bin/sh',
          '-c',
          'uname -m; if getconf GNU_LIBC_VERSION >/dev/null 2>&1; then echo glibc; elif ls /lib/ld-musl-* >/dev/null 2>&1; then echo musl; else echo unknown; fi',
        ]);
        if (facts.kind !== 'completed' || facts.exitCode !== 0) return await done(false, 'connect', 'The server did not report its platform.');
        const [machine = '', libcName = ''] = facts.stdout.trim().split('\n');
        const arch = /^(x86_64|amd64)$/.test(machine) ? 'x64' : /^(aarch64|arm64)$/.test(machine) ? 'arm64' : null;
        const libc = libcName === 'glibc' || libcName === 'musl' ? libcName : null;
        if (!arch || !libc) return await done(false, 'upload', `Sufox Remote has no program for this server (${machine || 'unknown'}, ${libcName || 'unknown'}).`);
        const local = this.deps.gateBinary?.(arch, libc) ?? null;
        if (!local)
          return await done(
            false,
            'upload',
            `This Sufox installation does not include the sufox-remote program for linux-${arch}${libc === 'musl' ? '-musl' : ''}. Build it (bun tools/build.ts remote) and install again.`,
          );
        try {
          uploaded = await this.deps.executor.upload(login, local, 'sufox-remote');
        } catch (e) {
          return await done(false, 'upload', text(e));
        }
      }

      // 3. Install as root.
      let out: Outcome;
      try {
        const script = await this.setupScriptFor(h, serviceUser, uploaded?.sha256);
        out = await asRoot(['/bin/sh', '-c', script, 'sufox-setup', ...(uploaded ? [uploaded.path] : [])], 180_000);
      } finally {
        if (uploaded) await plain(['rm', '-rf', '--', uploaded.dir]).catch(() => undefined);
      }
      if (out.kind === 'unknown')
        return await done(false, 'install', 'The connection dropped while the server was being set up. Run it again: every step is safe to repeat.', `${out.stdout}${out.stderr}`);
      if (out.kind === 'not_started') return await done(false, 'install', `Nothing was changed on the server: ${out.error.message}`);
      const printed = `${out.stdout}${out.stderr}`.trim();
      if (out.exitCode !== 0) return await done(false, 'install', `The setup stopped on the server (status ${out.exitCode}). Its last lines are below.`, printed);

      // 4. Prove the new login works, then use it.
      const adopted = await this.adoptServiceAccount(h.id, serviceUser);
      if (!adopted.ok) return await done(false, 'verify', `The server is set up, but Sufox could not use the new account yet. ${adopted.message}`, printed);
      // "The login it was added with" no longer exists on the record: remember what it was made of.
      const firstKey = h.identityFiles[0];
      this.rememberSetup(h.id, serviceUser, adminUser, identity.kind === 'current' ? (firstKey ? { kind: 'file', path: firstKey } : { kind: 'own' }) : identity);
      return await done(true, 'done', `Done. Sufox now logs in as ${serviceUser} with its own key${h.mode === 'remote' ? ', and the gate on the server accepted a test permit' : ''}.`, printed);
    } finally {
      this.setupRunning.delete(h.id);
    }
  }

  adminAuditQuery(q: AuditQuery): AuditEventView[] {
    return this.audit.query(q);
  }

  adminAuditVerify(): { ok: boolean; events: number; brokenAt: number | null } {
    return this.audit.verify();
  }

  adminSessions(): { id: string; label: string; identity: ClientIdentity; alive: boolean; lastSeenAt: string }[] {
    return this.sessions.list(100).map((s) => ({ id: s.id, label: s.label, identity: s.identity, alive: this.sessionAlive(s), lastSeenAt: s.lastSeenAt }));
  }
}
