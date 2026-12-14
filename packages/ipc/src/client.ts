import { connect, type Socket } from 'node:net';
import { type ErrorBody, LIMITS, type RpcReply, SufoxError } from '@sufox/shared';
import { LineDecoder } from './framing.ts';

type Pending = { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> | null };

/** Client side of the local RPC. Used by the CLI, the MCP adapter and tests. */
export class RpcClient {
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private readonly decoder = new LineDecoder(LIMITS.ipcMaxLineBytes);
  private readonly listeners = new Set<(event: string, data: unknown) => void>();
  private closedFlag = false;
  private readonly closeListeners = new Set<() => void>();

  private constructor(private readonly socket: Socket) {
    socket.on('data', (chunk: Buffer) => {
      for (const line of this.decoder.push(chunk)) this.onLine(line);
      if (this.decoder.overflow) this.close();
    });
    socket.on('close', () => this.teardown());
    socket.on('error', () => this.teardown());
  }

  static connect(path: string, timeoutMs = 3000): Promise<RpcClient> {
    return new Promise((resolve, reject) => {
      const socket = connect(path);
      const fail = () => {
        socket.destroy();
        reject(new SufoxError('BROKER_UNAVAILABLE', 'the Sufox broker is not running (start it with `sufox daemon start`)'));
      };
      const timer = setTimeout(fail, timeoutMs);
      socket.once('error', () => {
        clearTimeout(timer);
        fail();
      });
      socket.once('connect', () => {
        clearTimeout(timer);
        socket.removeAllListeners('error');
        resolve(new RpcClient(socket));
      });
    });
  }

  get closed(): boolean {
    return this.closedFlag;
  }

  onEvent(fn: (event: string, data: unknown) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  onClose(fn: () => void): void {
    this.closeListeners.add(fn);
  }

  private onLine(line: string): void {
    if (line.trim() === '') return;
    let msg: RpcReply | { event: string; data: unknown };
    try {
      msg = JSON.parse(line);
    } catch {
      this.close();
      return;
    }
    if ('event' in msg) {
      for (const l of this.listeners) l(msg.event, msg.data);
      return;
    }
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    if (p.timer) clearTimeout(p.timer);
    if (msg.ok) p.resolve(msg.result);
    else p.reject(SufoxError.from(msg.error as ErrorBody));
  }

  /** `timeoutMs` 0 waits as long as the connection lives. */
  call<T = unknown>(method: string, params?: unknown, timeoutMs = 30_000): Promise<T> {
    if (this.closedFlag) return Promise.reject(new SufoxError('BROKER_UNAVAILABLE', 'the connection to the Sufox broker is closed'));
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer =
        timeoutMs > 0
          ? setTimeout(() => {
              this.pending.delete(id);
              reject(new SufoxError('BROKER_UNAVAILABLE', 'the Sufox broker did not answer in time'));
            }, timeoutMs)
          : null;
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      this.socket.write(`${JSON.stringify({ id, method, params })}\n`);
    });
  }

  private teardown(): void {
    if (this.closedFlag) return;
    this.closedFlag = true;
    for (const p of this.pending.values()) {
      if (p.timer) clearTimeout(p.timer);
      p.reject(new SufoxError('BROKER_UNAVAILABLE', 'the connection to the Sufox broker was lost; the state of requests in flight is kept by the broker'));
    }
    this.pending.clear();
    for (const fn of this.closeListeners) fn();
  }

  close(): void {
    this.socket.destroy();
    this.teardown();
  }
}
