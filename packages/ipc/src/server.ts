/**
 * Local RPC over a Unix socket.
 *
 * The socket lives in a directory only the user can enter and is itself 0600, so the kernel already
 * refuses other users. Each connection additionally carries the peer's pid and uid as the kernel reports
 * them (SO_PEERCRED); the handler decides what a peer may do.
 */
import { chmodSync, existsSync, unlinkSync } from 'node:fs';
import { connect } from 'node:net';
import { type PeerCred, peerCred } from '@sufox/platform';
import { LIMITS, type RpcCall, SufoxError, toErrorBody } from '@sufox/shared';
import { LineDecoder, SocketWriter } from './framing.ts';

export interface Connection {
  readonly id: number;
  /** `null` when the platform could not tell who is on the other end. */
  readonly peer: PeerCred | null;
  /** Free for the handler: session, subscriptions. */
  readonly state: Map<string, unknown>;
  readonly closed: boolean;
  event(name: string, data: unknown): void;
  close(): void;
}

export interface RpcServerOptions {
  path: string;
  /** Return `false` to refuse the connection before any message is read. */
  accept?: (conn: Connection) => boolean;
  handle: (conn: Connection, method: string, params: unknown) => Promise<unknown>;
  onClose?: (conn: Connection) => void;
  /** Calls in flight per connection; more are refused. */
  maxInFlight?: number;
}

export interface RpcServer {
  readonly path: string;
  readonly connections: ReadonlySet<Connection>;
  stop(): void;
}

interface ConnData {
  conn: ConnImpl;
  decoder: LineDecoder;
  writer: SocketWriter;
  inFlight: number;
}

class ConnImpl implements Connection {
  readonly state = new Map<string, unknown>();
  closed = false;
  constructor(
    readonly id: number,
    readonly peer: PeerCred | null,
    private readonly sendLine: (line: string) => void,
    private readonly end: () => void,
  ) {}

  event(name: string, data: unknown): void {
    if (!this.closed) this.sendLine(`${JSON.stringify({ event: name, data })}\n`);
  }

  reply(line: string): void {
    if (!this.closed) this.sendLine(line);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.end();
  }
}

/** True when something is accepting connections on the socket path. */
export function socketAlive(path: string, timeoutMs = 500): Promise<boolean> {
  return new Promise((resolve) => {
    if (!existsSync(path)) return resolve(false);
    const s = connect(path);
    const done = (v: boolean) => {
      s.destroy();
      resolve(v);
    };
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
    setTimeout(() => done(false), timeoutMs).unref?.();
  });
}

export async function listenRpc(opts: RpcServerOptions): Promise<RpcServer> {
  if (await socketAlive(opts.path)) {
    throw new SufoxError('BROKER_UNAVAILABLE', 'another Sufox broker is already running for this user');
  }
  if (existsSync(opts.path)) unlinkSync(opts.path);

  const connections = new Set<Connection>();
  const maxInFlight = opts.maxInFlight ?? 32;
  const ownUid = typeof process.getuid === 'function' ? process.getuid() : null;
  let nextId = 1;

  const previousUmask = process.umask(0o177);
  let server: ReturnType<typeof Bun.listen<ConnData>>;
  try {
    server = Bun.listen<ConnData>({
      unix: opts.path,
      socket: {
        open(socket) {
          const peer = peerCred((socket as unknown as { fd: number }).fd);
          const writer = new SocketWriter(
            (data) => socket.write(data),
            8 * 1024 * 1024,
            () => socket.end(),
          );
          const conn = new ConnImpl(
            nextId++,
            peer,
            (line) => writer.send(line),
            () => socket.end(),
          );
          socket.data = { conn, decoder: new LineDecoder(LIMITS.ipcMaxLineBytes), writer, inFlight: 0 };
          // Another user cannot reach the socket through the file system; this covers a passed descriptor.
          if (peer && ownUid !== null && peer.uid !== ownUid) return conn.close();
          if (opts.accept && !opts.accept(conn)) return conn.close();
          connections.add(conn);
        },
        data(socket, chunk) {
          const d = socket.data;
          if (!d || d.conn.closed) return;
          const lines = d.decoder.push(chunk);
          if (d.decoder.overflow) return d.conn.close();
          for (const line of lines) {
            if (line.trim() === '') continue;
            let call: RpcCall;
            try {
              call = JSON.parse(line) as RpcCall;
            } catch {
              return d.conn.close();
            }
            if (typeof call?.id !== 'number' || typeof call.method !== 'string') return d.conn.close();
            if (d.inFlight >= maxInFlight) {
              d.conn.reply(`${JSON.stringify({ id: call.id, ok: false, error: { code: 'RATE_LIMITED', message: 'too many calls in flight' } })}\n`);
              continue;
            }
            d.inFlight++;
            opts
              .handle(d.conn, call.method, call.params)
              .then(
                (result) => d.conn.reply(`${JSON.stringify({ id: call.id, ok: true, result: result ?? null })}\n`),
                (e) => d.conn.reply(`${JSON.stringify({ id: call.id, ok: false, error: toErrorBody(e) })}\n`),
              )
              .finally(() => {
                d.inFlight--;
              });
          }
        },
        drain(socket) {
          socket.data?.writer.drain();
        },
        close(socket) {
          const d = socket.data;
          if (!d) return;
          d.conn.closed = true;
          if (connections.delete(d.conn)) opts.onClose?.(d.conn);
        },
        error(socket) {
          socket.data?.conn.close();
        },
      },
    });
  } finally {
    process.umask(previousUmask);
  }
  chmodSync(opts.path, 0o600);

  return {
    path: opts.path,
    connections,
    stop() {
      for (const c of [...connections]) c.close();
      server.stop(true);
      try {
        unlinkSync(opts.path);
      } catch {
        // already gone
      }
    },
  };
}
