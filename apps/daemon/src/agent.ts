/**
 * The agent channel. Everything here acts on the caller's own session: create, read, cancel. There is no
 * method that approves, reads a secret, registers a host or changes a policy, and the dispatcher refuses
 * any name that is not in `AGENT_METHODS`.
 */
import type { Broker, SessionRecord } from '@sufox/core';
import type { Connection } from '@sufox/ipc';
import { observeClient } from '@sufox/platform';
import { AGENT_METHODS, type AgentMethod, BatchRef, CreateBatchRequest, CreateCommandRequest, CreateFileWriteRequest, Hello, RequestRef, SufoxError, UiOpen, WaitRequest, z } from '@sufox/shared';

export interface AgentDeps {
  broker: Broker;
  openUi: (view: string, host: string | undefined) => { opened: boolean; detail: string };
  doctor: () => Promise<unknown>;
}

function parse<T extends z.ZodType>(schema: T, params: unknown): z.infer<T> {
  const res = schema.safeParse(params ?? {});
  if (!res.success) {
    const issue = res.error.issues[0];
    throw new SufoxError('INVALID_REQUEST', `${issue?.path.join('.') || 'request'}: ${issue?.message ?? 'invalid'}`);
  }
  return res.data;
}

const ListParams = z.object({ limit: z.number().int().min(1).max(200).default(50) });
const HostRef = z.object({ host: z.string().min(1).max(128) });
const PermissionRef = z.object({ permissionId: z.string().min(1).max(64) });
const LockParams = z.object({ reason: z.string().max(120).optional() });

export function agentHandler(deps: AgentDeps) {
  const { broker } = deps;

  const sessionOf = (conn: Connection, hello?: Hello): SessionRecord => {
    const existing = conn.state.get('session') as SessionRecord | undefined;
    if (existing && !hello) return existing;
    const observed = conn.peer ? observeClient(conn.peer.pid) : null;
    const session = broker.resolveSession(
      observed
        ? { peer: observed.peer, chain: observed.chain, agent: observed.agent ? { name: observed.agent.name } : null, anchor: { pid: observed.anchor.pid, startTime: observed.anchor.startTime } }
        : null,
      hello ? { kind: hello.client.kind, name: hello.client.name } : { kind: 'other' },
    );
    conn.state.set('session', session);
    return session;
  };

  const table: Record<AgentMethod, (conn: Connection, params: unknown) => Promise<unknown> | unknown> = {
    hello: (conn, p) => {
      const s = sessionOf(conn, parse(Hello, p));
      return { sessionId: s.id, identity: s.identity.status, status: broker.status() };
    },
    'broker.status': () => broker.status(),
    'broker.lock': (conn, p) => broker.lock(parse(LockParams, p).reason ?? 'locked from the command line', `session ${sessionOf(conn).id}`),
    'broker.panic': (conn) => broker.panic(`session ${sessionOf(conn).id}`),
    'hosts.list': () => broker.listHosts(),
    'hosts.get': (_c, p) => broker.getHost(parse(HostRef, p).host),
    'request.create': (conn, p) => broker.createCommand(sessionOf(conn), parse(CreateCommandRequest, p)),
    'request.createBatch': (conn, p) => broker.createBatch(sessionOf(conn), parse(CreateBatchRequest, p)),
    'request.createFileWrite': (conn, p) => broker.createFileWrite(sessionOf(conn), parse(CreateFileWriteRequest, p)),
    'request.get': (conn, p) => broker.getRequest(sessionOf(conn), parse(RequestRef, p).requestId),
    'request.wait': (conn, p) => {
      const q = parse(WaitRequest, p);
      return broker.waitRequest(sessionOf(conn), q.requestId, q.waitMs);
    },
    'request.list': (conn, p) => broker.listRequests(sessionOf(conn), parse(ListParams, p).limit),
    'request.cancel': (conn, p) => broker.cancelRequest(sessionOf(conn), parse(RequestRef, p).requestId),
    'batch.get': (conn, p) => {
      const q = parse(BatchRef, p);
      return broker.getBatch(sessionOf(conn), q.batchId, q.waitMs);
    },
    'permissions.list': (conn) => broker.listPermissions(sessionOf(conn)),
    'permissions.revoke': (conn, p) => broker.revokePermission(sessionOf(conn), parse(PermissionRef, p).permissionId),
    'audit.list': (conn, p) => broker.auditForSession(sessionOf(conn), parse(ListParams, p).limit),
    'ui.open': (_c, p) => {
      const q = parse(UiOpen, p);
      return deps.openUi(q.view, q.host);
    },
    'doctor.run': () => deps.doctor(),
  };

  return async (conn: Connection, method: string, params: unknown): Promise<unknown> => {
    if (!(AGENT_METHODS as readonly string[]).includes(method)) {
      throw new SufoxError('FORBIDDEN', `"${method.slice(0, 60)}" is not available on the agent channel`);
    }
    return table[method as AgentMethod](conn, params);
  };
}
