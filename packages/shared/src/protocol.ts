/**
 * Wire contract of the two local channels.
 *
 *  - agent channel: create, read and cancel the caller's own requests. Nothing here can approve, read a
 *    secret, change a policy or learn about another session.
 *  - admin channel: the trusted desktop UI. Hosts, credentials, decisions, policies, lock.
 *
 * Messages are JSON, one per line. A call is `{id, method, params}`; the answer is `{id, ok, result|error}`.
 * The admin channel also receives `{event, data}` lines after `admin.subscribe`.
 */
import { z } from 'zod';

export { z };

import { LIMITS } from './constants.ts';

const Arg = z
  .string()
  .max(LIMITS.maxArgBytes)
  .refine((s) => !s.includes('\0'), 'arguments cannot contain NUL');

export const HostAlias = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]*$/, 'host alias: letters, digits, dot, dash, underscore');

export const UnixUser = z
  .string()
  .min(1)
  .max(64)
  .regex(/^[a-z_][a-z0-9_.-]*\$?$/i, 'not a valid user name');

export const Reason = z.string().max(LIMITS.maxReasonChars).optional();

export const Hello = z.object({
  client: z.object({
    kind: z.enum(['cli', 'mcp', 'other']),
    name: z.string().max(100).optional(),
    version: z.string().max(40).optional(),
  }),
});
export type Hello = z.infer<typeof Hello>;

export const CreateCommandRequest = z.object({
  kind: z.enum(['exec', 'sudo']),
  host: HostAlias,
  command: Arg.min(1),
  args: z.array(Arg).max(LIMITS.maxArgs).default([]),
  runAs: UnixUser.optional(),
  reason: Reason,
  timeoutMs: z.number().int().min(1000).max(LIMITS.maxTimeoutMs).optional(),
});
export type CreateCommandRequest = z.infer<typeof CreateCommandRequest>;

export const CreateBatchRequest = z.object({
  host: HostAlias,
  items: z
    .array(
      z.object({
        command: Arg.min(1),
        args: z.array(Arg).max(LIMITS.maxArgs).default([]),
        runAs: UnixUser.optional(),
        timeoutMs: z.number().int().min(1000).max(LIMITS.maxTimeoutMs).optional(),
      }),
    )
    .min(1)
    .max(LIMITS.maxBatchItems),
  reason: Reason,
  stopOnFailure: z.boolean().default(true),
});
export type CreateBatchRequest = z.infer<typeof CreateBatchRequest>;

export const CreateFileWriteRequest = z.object({
  host: HostAlias,
  path: z
    .string()
    .min(2)
    .max(4096)
    .regex(/^\/[^\0\n\r]*$/, 'path must be absolute, without newlines'),
  /** UTF-8 text; binary files are out of scope. */
  content: z.string().max(LIMITS.maxFileBytes),
  /** Only for a file that does not exist yet. */
  mode: z
    .string()
    .regex(/^0?[0-7]{3}$/)
    .optional(),
  reason: Reason,
});
export type CreateFileWriteRequest = z.infer<typeof CreateFileWriteRequest>;

export const RequestRef = z.object({ requestId: z.string().min(1).max(64) });
export const WaitRequest = z.object({
  requestId: z.string().min(1).max(64),
  /** How long to hold the call open waiting for a final state. */
  waitMs: z
    .number()
    .int()
    .min(0)
    .max(10 * 60 * 1000)
    .default(0),
});
export const BatchRef = z.object({
  batchId: z.string().min(1).max(64),
  waitMs: z
    .number()
    .int()
    .min(0)
    .max(10 * 60 * 1000)
    .default(0),
});

export const UiOpen = z.object({
  view: z.enum(['requests', 'servers', 'activity', 'permissions', 'settings']),
  host: HostAlias.optional(),
});

export interface RpcCall {
  id: number;
  method: string;
  params?: unknown;
}

export type RpcReply = { id: number; ok: true; result: unknown } | { id: number; ok: false; error: { code: string; message: string; details?: Record<string, unknown> } };

export interface RpcEvent {
  event: string;
  data: unknown;
}

/** Methods an agent may call. The server rejects anything else on the agent socket. */
export const AGENT_METHODS = [
  'hello',
  'broker.status',
  'broker.lock',
  'broker.panic',
  'hosts.list',
  'hosts.get',
  'request.create',
  'request.createBatch',
  'request.createFileWrite',
  'request.get',
  'request.wait',
  'request.list',
  'request.cancel',
  'batch.get',
  'permissions.list',
  'permissions.revoke',
  'audit.list',
  'ui.open',
  'doctor.run',
] as const;
export type AgentMethod = (typeof AGENT_METHODS)[number];
