/**
 * The admin channel: what the trusted desktop UI may do. The transport has already established that the
 * peer is the trusted UI binary (see `acceptAdmin`); every method still validates its input.
 */
import type { AdminContext, Broker } from '@sufox/core';
import type { Connection } from '@sufox/ipc';
import { HostAlias, SufoxError, UnixUser, z } from '@sufox/shared';

export interface AdminDeps {
  broker: Broker;
  doctor: () => Promise<unknown>;
  contextOf: (conn: Connection) => AdminContext;
}

const Id = z.string().min(1).max(64);
const Env = z.enum(['development', 'staging', 'production', 'other']);
const Secret = z.string().min(1).max(1024);
const HostKey = z.object({ type: z.string().max(64), key: z.string().max(4096), fingerprint: z.string().max(128).optional() });
const AbsPath = z.string().max(1024).regex(/^\//);
const Endpoint = {
  hostname: z.string().min(1).max(253),
  port: z.number().int().min(1).max(65535),
  sshUser: UnixUser,
  identityFiles: z.array(AbsPath).max(16).default([]),
  certificateFiles: z.array(AbsPath).max(16).optional(),
  identityAgent: z.string().max(1024).optional(),
  hostKeys: z.array(HostKey).min(1).max(8),
};
const ArgConstraint = z.object({ eq: z.string().max(4096).optional(), oneOf: z.array(z.string().max(4096)).max(50).optional(), pattern: z.string().max(128).optional() });
const FileBase = z.union([z.object({ kind: z.literal('existing'), sha256: z.string().length(64) }), z.object({ kind: z.literal('new') })]);

const S = {
  requestsList: z.object({
    status: z.enum(['pending', 'history', 'all']).default('all'),
    host: z.string().max(128).optional(),
    sessionId: Id.optional(),
    limit: z.number().int().min(1).max(500).optional(),
  }),
  id: z.object({ id: Id }),
  setupScript: z.object({ id: Id, serviceUser: z.string().max(32).optional() }),
  adoptSetup: z.object({ id: Id, serviceUser: z.string().max(32) }),
  runSetup: z.object({
    id: Id,
    serviceUser: z.string().max(32),
    adminUser: z.string().min(1).max(64),
    identity: z.discriminatedUnion('kind', [z.object({ kind: z.literal('current') }), z.object({ kind: z.literal('own') }), z.object({ kind: z.literal('file'), path: z.string().min(2).max(1024) })]),
    sudoPassword: z.string().max(1024).optional(),
  }),
  approve: z.object({
    id: Id,
    specDigest: z.string().length(64),
    confirmText: z.string().max(128).optional(),
    fileBase: FileBase.optional(),
    permission: z
      .object({
        ttlSec: z
          .number()
          .int()
          .min(30)
          .max(8 * 3600),
        maxUses: z.number().int().min(1).max(1000).nullable().optional(),
      })
      .optional(),
  }),
  deny: z.object({ id: Id, note: z.string().max(200).optional() }),
  filePreview: z.object({ id: Id, privileged: z.boolean().default(false) }),
  batchDecide: z.object({ id: Id, digest: z.string().length(64), approve: z.array(Id).max(64), confirmText: z.string().max(128).optional() }),
  inspect: z.object({ alias: HostAlias.optional(), hostname: z.string().max(253).optional(), port: z.number().int().min(1).max(65535).optional(), allowMatchExec: z.boolean().optional() }),
  register: z.object({ alias: HostAlias, environment: Env, mode: z.enum(['password', 'restricted', 'remote']).optional(), sourceAlias: HostAlias.nullable().optional(), ...Endpoint }),
  reverify: z.object({ id: Id, ...Endpoint }),
  registerLocal: z.object({ alias: HostAlias, environment: Env }),
  update: z.object({
    id: Id,
    patch: z
      .object({
        environment: Env,
        enabled: z.boolean(),
        execPolicy: z.enum(['approve', 'allow', 'deny']),
        allowInterpreters: z.boolean(),
        mode: z.enum(['password', 'restricted', 'remote']),
        restrictedActions: z
          .array(z.array(z.string().max(4096)).min(1).max(64))
          .max(100)
          .nullable(),
        remote: z.object({ audience: z.string().max(64), gatePath: z.string().max(256) }).nullable(),
      })
      .partial(),
  }),
  credSet: z.object({ hostId: Id, provider: z.enum(['keychain', 'file']), secret: Secret }),
  credArx: z.object({ hostId: Id, itemId: z.string().min(1).max(128), field: z.string().max(128).nullable().default(null) }),
  hostId: z.object({ hostId: Id }),
  passphrase: z.object({ passphrase: z.string().min(1).max(1024) }),
  vaultId: z.object({ id: z.enum(['keychain', 'file', 'arx']) }),
  arxConfigure: z.object({ config: z.object({ serverUrl: z.string().min(1).max(512), email: z.string().min(3).max(254) }).nullable() }),
  arxLogin: z.object({ masterPassword: z.string().min(1).max(1024), totp: z.string().max(16).optional() }),
  arxSearch: z.object({ query: z.string().max(200).default('') }),
  arxRestore: z.object({ itemId: z.string().min(1).max(128) }),
  arxSyncSettings: z.object({ patch: z.object({ enabled: z.boolean(), environment: Env, identityFile: z.string().max(4096).nullable() }).partial() }),
  managed: z.object({ target: z.enum(['keychain', 'file']) }),
  permCreate: z.object({
    sessionId: Id,
    host: HostAlias,
    kind: z.enum(['exec', 'sudo']),
    runAs: UnixUser.optional(),
    argv: z.array(ArgConstraint).min(1).max(256),
    ttlSec: z
      .number()
      .int()
      .min(30)
      .max(8 * 3600),
    maxUses: z.number().int().min(1).max(1000).nullable().optional(),
  }),
  audit: z.object({
    limit: z.number().int().min(1).max(1000).optional(),
    beforeId: z.number().int().optional(),
    hostAlias: z.string().max(128).optional(),
    sessionId: Id.optional(),
    requestId: Id.optional(),
    type: z.string().max(64).optional(),
    since: z.string().max(40).optional(),
    until: z.string().max(40).optional(),
  }),
  settings: z.object({
    patch: z
      .object({
        approvalTimeoutSec: z.number(),
        commandTimeoutSec: z.number(),
        osAuth: z.enum(['never', 'critical', 'production', 'always']),
        permissions: z.object({ development: z.boolean(), staging: z.boolean(), production: z.boolean(), other: z.boolean() }).partial(),
        auditRetentionDays: z.number(),
        notifications: z.boolean(),
        fileVaultAutoLockMinutes: z.number(),
      })
      .partial(),
  }),
  lock: z.object({ reason: z.string().max(120).optional() }),
};

function parse<T extends z.ZodType>(schema: T, params: unknown): z.infer<T> {
  const res = schema.safeParse(params ?? {});
  if (!res.success) {
    const issue = res.error.issues[0];
    throw new SufoxError('INVALID_REQUEST', `${issue?.path.join('.') || 'request'}: ${issue?.message ?? 'invalid'}`);
  }
  return res.data;
}

/** zod's `.partial()` yields `T | undefined` members; the broker's patches use absent keys instead. */
function defined<T extends object>(o: T): { [K in keyof T]?: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as { [K in keyof T]?: Exclude<T[K], undefined> };
}

export function adminHandler(deps: AdminDeps) {
  const { broker } = deps;
  type Fn = (conn: Connection, params: unknown) => Promise<unknown> | unknown;
  const ctx = deps.contextOf;

  const table: Record<string, Fn> = {
    'admin.subscribe': (conn) => {
      if (!conn.state.get('subscribed')) {
        conn.state.set('subscribed', true);
        broker.uiConnected(1);
      }
      return { status: broker.status() };
    },
    'state.get': async () => ({ status: broker.status(), settings: broker.getSettings(), vaults: await broker.vaultStatuses() }),
    'doctor.run': () => deps.doctor(),

    'requests.list': (_c, p) => broker.adminListRequests(defined(parse(S.requestsList, p))),
    'requests.get': (_c, p) => broker.adminGetRequest(parse(S.id, p).id),
    'requests.approve': (conn, p) => {
      const q = parse(S.approve, p);
      return broker.approve(
        q.id,
        defined({ specDigest: q.specDigest, confirmText: q.confirmText, fileBase: q.fileBase, permission: q.permission ? defined(q.permission) : undefined }) as Parameters<Broker['approve']>[1],
        ctx(conn),
      );
    },
    'requests.deny': (conn, p) => {
      const q = parse(S.deny, p);
      return broker.deny(q.id, ctx(conn), q.note);
    },
    'requests.filePreview': (conn, p) => {
      const q = parse(S.filePreview, p);
      return broker.adminFilePreview(q.id, q.privileged, ctx(conn));
    },
    'batches.get': (_c, p) => broker.adminGetBatch(parse(S.id, p).id),
    'batches.decide': (conn, p) => {
      const q = parse(S.batchDecide, p);
      return broker.decideBatch(q.id, defined({ digest: q.digest, approve: q.approve, confirmText: q.confirmText }) as Parameters<Broker['decideBatch']>[1], ctx(conn));
    },
    'batches.deny': (conn, p) => broker.denyBatch(parse(S.id, p).id, ctx(conn)),

    'hosts.list': () => broker.adminListHosts(),
    'hosts.discover': () => broker.adminDiscover(),
    'hosts.inspect': (_c, p) => broker.adminInspect(defined(parse(S.inspect, p))),
    'hosts.register': (conn, p) => {
      const q = parse(S.register, p);
      return broker.adminRegisterHost(
        defined({ ...q, hostKeys: q.hostKeys.map((k) => ({ type: k.type, key: k.key, fingerprint: k.fingerprint ?? '' })) }) as Parameters<Broker['adminRegisterHost']>[0],
        ctx(conn),
      );
    },
    'hosts.registerLocal': (conn, p) => broker.adminRegisterLocal(parse(S.registerLocal, p), ctx(conn)),
    'hosts.reverify': (conn, p) => {
      const { id, ...rest } = parse(S.reverify, p);
      return broker.adminReverifyHost(
        id,
        defined({ ...rest, hostKeys: rest.hostKeys.map((k) => ({ type: k.type, key: k.key, fingerprint: k.fingerprint ?? '' })) }) as Parameters<Broker['adminReverifyHost']>[1],
        ctx(conn),
      );
    },
    'hosts.update': (conn, p) => {
      const q = parse(S.update, p);
      return broker.adminUpdateHost(q.id, defined(q.patch), ctx(conn));
    },
    'hosts.delete': (conn, p) => broker.adminDeleteHost(parse(S.id, p).id, ctx(conn)),
    'hosts.probe': (_c, p) => broker.adminProbeHost(parse(S.id, p).id),
    'hosts.generateKey': (conn, p) => broker.adminGenerateHostKey(parse(S.id, p).id, ctx(conn)),
    'hosts.setupScript': (_c, p) => {
      const q = parse(S.setupScript, p);
      return broker.adminSetupScript(q.id, q.serviceUser);
    },
    'hosts.setupOptions': (_c, p) => broker.adminSetupOptions(parse(S.id, p).id),
    'hosts.runSetup': (conn, p) => {
      const q = parse(S.runSetup, p);
      return broker.adminRunSetup({ id: q.id, serviceUser: q.serviceUser, adminUser: q.adminUser, identity: q.identity, ...(q.sudoPassword ? { sudoPassword: q.sudoPassword } : {}) }, ctx(conn));
    },
    'hosts.adoptSetup': (conn, p) => broker.adminAdoptSetup(parse(S.adoptSetup, p), ctx(conn)),

    'credentials.set': (conn, p) => {
      const q = parse(S.credSet, p);
      return broker.adminSetCredential(q.hostId, q.provider, q.secret, ctx(conn));
    },
    'credentials.linkArx': (conn, p) => {
      const q = parse(S.credArx, p);
      return broker.adminLinkArx(q.hostId, q.itemId, q.field, ctx(conn));
    },
    'credentials.delete': (conn, p) => broker.adminDeleteCredential(parse(S.hostId, p).hostId, ctx(conn)),
    'credentials.test': (conn, p) => broker.adminTestCredential(parse(S.hostId, p).hostId, ctx(conn)),

    'vaults.status': () => broker.vaultStatuses(),
    'vaults.fileInit': (conn, p) => broker.adminFileVaultInit(parse(S.passphrase, p).passphrase, ctx(conn)),
    'vaults.fileUnlock': (conn, p) => broker.adminFileVaultUnlock(parse(S.passphrase, p).passphrase, ctx(conn)),
    'vaults.lock': (conn, p) => broker.adminLockVault(parse(S.vaultId, p).id, ctx(conn)),
    'vaults.arxConfigure': (conn, p) => broker.adminArxConfigure(parse(S.arxConfigure, p).config, ctx(conn)),
    'vaults.arxLogin': (conn, p) => {
      const q = parse(S.arxLogin, p);
      return broker.adminArxLogin(q.masterPassword, q.totp, ctx(conn));
    },
    'vaults.arxSearch': (_c, p) => broker.adminArxSearch(parse(S.arxSearch, p).query),
    'vaults.arxSyncStatus': () => broker.arxSyncView(),
    'vaults.arxSync': () => broker.adminArxSync(),
    'vaults.arxRestore': (conn, p) => broker.adminArxRestore(parse(S.arxRestore, p).itemId, ctx(conn)),
    'vaults.arxSyncSettings': (conn, p) => broker.adminArxSyncSettings(defined(parse(S.arxSyncSettings, p).patch), ctx(conn)),
    'vaults.setManaged': (conn, p) => broker.adminSetManagedVault(parse(S.managed, p).target, ctx(conn)),
    'remote.publicKey': () => broker.adminRemotePublicKey(),

    'permissions.list': () => broker.listPermissions(null),
    'permissions.create': (_c, p) => broker.adminCreatePermission(defined(parse(S.permCreate, p)) as Parameters<Broker['adminCreatePermission']>[0]),
    'permissions.revoke': (_c, p) => broker.revokePermission(null, parse(S.id, p).id),
    'sessions.list': () => broker.adminSessions(),

    'audit.query': (_c, p) => broker.adminAuditQuery(defined(parse(S.audit, p))),
    'audit.verify': () => broker.adminAuditVerify(),

    'settings.get': () => broker.getSettings(),
    'settings.update': (conn, p) => {
      const q = parse(S.settings, p);
      return broker.adminUpdateSettings(
        defined({ ...q.patch, permissions: q.patch.permissions ? defined(q.patch.permissions) : undefined }) as Parameters<Broker['adminUpdateSettings']>[0],
        ctx(conn),
      );
    },
    'broker.lock': (_c, p) => broker.lock(parse(S.lock, p).reason ?? 'locked in the desktop app', 'ui'),
    'broker.unlock': (conn) => broker.unlock(ctx(conn)),
    'broker.panic': () => broker.panic('ui'),
  };

  return {
    methods: Object.keys(table),
    handle: async (conn: Connection, method: string, params: unknown): Promise<unknown> => {
      const fn = Object.hasOwn(table, method) ? table[method] : undefined;
      if (!fn) throw new SufoxError('INVALID_REQUEST', `unknown method "${method.slice(0, 60)}"`);
      const result = await fn(conn, params);
      return result === undefined ? null : result;
    },
  };
}
