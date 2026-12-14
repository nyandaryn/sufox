/**
 * What the kernel says about the process on the other end of a local socket (Linux).
 *
 * This is the only client identity Sufox does not take from the client itself. It is still not proof of
 * which product is asking: a process of the same user can start any binary it likes. It is shown as
 * "observed", never as "verified" (spec §3.1).
 */
import { dlopen, FFIType, ptr } from 'bun:ffi';
import { closeSync, openSync, readFileSync, readlinkSync } from 'node:fs';
import { KNOWN_AGENTS, type ProcessInfo } from '@sufox/shared';

export interface PeerCred {
  pid: number;
  uid: number;
  gid: number;
}

type Libc = {
  getsockopt(fd: number, level: number, name: number, val: unknown, len: unknown): number;
  prctl(option: number, a: bigint, b: bigint, c: bigint, d: bigint): number;
  flock(fd: number, op: number): number;
};

let libc: Libc | null | undefined;

function getLibc(): Libc | null {
  if (libc !== undefined) return libc;
  if (process.platform !== 'linux') {
    libc = null;
    return libc;
  }
  try {
    const lib = dlopen('libc.so.6', {
      getsockopt: { args: [FFIType.i32, FFIType.i32, FFIType.i32, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
      prctl: { args: [FFIType.i32, FFIType.u64, FFIType.u64, FFIType.u64, FFIType.u64], returns: FFIType.i32 },
      flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
    });
    libc = lib.symbols as unknown as Libc;
  } catch {
    libc = null;
  }
  return libc;
}

const SOL_SOCKET = 1;
const SO_PEERCRED = 17;

/** Credentials of the peer of a connected Unix socket, or `null` when the platform cannot tell. */
export function peerCred(fd: number): PeerCred | null {
  const c = getLibc();
  if (!c || !Number.isInteger(fd) || fd < 0) return null;
  const buf = new Uint8Array(12);
  const len = new Uint32Array([12]);
  if (c.getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ptr(buf), ptr(len)) !== 0) return null;
  const dv = new DataView(buf.buffer);
  const pid = dv.getInt32(0, true);
  if (pid <= 0) return null;
  return { pid, uid: dv.getUint32(4, true), gid: dv.getUint32(8, true) };
}

const LOCK_EX = 2;
const LOCK_NB = 4;

/**
 * Takes an exclusive lock on `path` for as long as this process lives (or until `release`). The kernel
 * drops it when the process ends, however it ends, so a crashed broker never leaves a stale lock.
 * `busy`: another process holds it. `unsupported`: no flock here; the caller must decide another way.
 */
export function lockInstance(path: string): { state: 'locked'; release(): void } | { state: 'busy' | 'unsupported' } {
  const c = getLibc();
  if (!c) return { state: 'unsupported' };
  const fd = openSync(path, 'a', 0o600);
  let ok: boolean;
  try {
    ok = c.flock(fd, LOCK_EX | LOCK_NB) === 0;
  } catch {
    closeSync(fd);
    return { state: 'unsupported' };
  }
  if (!ok) {
    closeSync(fd);
    return { state: 'busy' };
  }
  let open = true;
  return {
    state: 'locked',
    release() {
      if (!open) return;
      open = false;
      closeSync(fd);
    },
  };
}

const PR_SET_DUMPABLE = 4;
const PR_GET_DUMPABLE = 3;

/**
 * Makes this process non-dumpable: other processes of the same user can no longer attach a debugger or
 * read its memory through /proc, and it leaves no core dump. Returns whether the kernel confirmed it.
 */
export function hardenProcess(): boolean {
  const c = getLibc();
  if (!c) return false;
  try {
    if (c.prctl(PR_SET_DUMPABLE, 0n, 0n, 0n, 0n) !== 0) return false;
    return c.prctl(PR_GET_DUMPABLE, 0n, 0n, 0n, 0n) === 0;
  } catch {
    return false;
  }
}

export interface ProcDetails extends ProcessInfo {
  ppid: number;
  /** Start time in clock ticks since boot: together with the pid it names one process, even after pid reuse. */
  startTime: string;
  sid: number;
  argv0: string | null;
}

export function readProc(pid: number): ProcDetails | null {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    // "pid (comm) state ppid pgrp session ..." where comm may contain spaces and parentheses.
    const open = stat.indexOf('(');
    const close = stat.lastIndexOf(')');
    if (open < 0 || close < 0) return null;
    const comm = stat.slice(open + 1, close);
    const rest = stat.slice(close + 2).split(' ');
    const ppid = Number(rest[1]);
    const sid = Number(rest[3]);
    const startTime = rest[19] ?? '';
    let exe: string | null = null;
    try {
      exe = readlinkSync(`/proc/${pid}/exe`);
    } catch {
      exe = null;
    }
    let argv0: string | null = null;
    try {
      argv0 = readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0')[0] || null;
    } catch {
      argv0 = null;
    }
    return { pid, ppid, comm, exe, startTime, sid, argv0 };
  } catch {
    return null;
  }
}

/** The process and its ancestors, nearest first, up to (not including) pid 1. */
export function ancestry(pid: number, max = 32): ProcDetails[] {
  const chain: ProcDetails[] = [];
  let cur = pid;
  const seen = new Set<number>();
  while (cur > 1 && chain.length < max && !seen.has(cur)) {
    seen.add(cur);
    const info = readProc(cur);
    if (!info) break;
    chain.push(info);
    cur = info.ppid;
  }
  return chain;
}

export function isAlive(pid: number, startTime: string): boolean {
  const info = readProc(pid);
  return info !== null && info.startTime === startTime;
}

const base = (p: string | null) =>
  p
    ? (p
        .replace(/ \(deleted\)$/, '')
        .split('/')
        .pop() ?? '')
    : '';

/** The name of a known agent this process is, judged by its executable and command name. */
export function agentNameOf(p: ProcDetails): string | null {
  for (const candidate of [base(p.exe), p.comm ?? '', base(p.argv0)]) {
    for (const known of KNOWN_AGENTS) {
      if (candidate && known.match.test(candidate)) return known.name || candidate;
    }
  }
  return null;
}

export interface ObservedClient {
  peer: ProcDetails;
  chain: ProcDetails[];
  /** Nearest ancestor that is a known agent. */
  agent: { name: string; proc: ProcDetails } | null;
  /**
   * The process a session is anchored to: the agent if one was found, otherwise the session leader of the
   * peer (typically the interactive shell of a terminal).
   */
  anchor: ProcDetails;
}

export function observeClient(pid: number): ObservedClient | null {
  const chain = ancestry(pid);
  const peer = chain[0];
  if (!peer) return null;
  let agent: ObservedClient['agent'] = null;
  // The peer itself is the Sufox client (CLI or MCP adapter); the agent is somewhere above it.
  for (const p of chain.slice(1)) {
    const name = agentNameOf(p);
    if (name) {
      agent = { name, proc: p };
      break;
    }
  }
  let anchor = agent?.proc ?? null;
  if (!anchor) {
    const leader = chain.find((p) => p.pid === peer.sid) ?? readProc(peer.sid);
    anchor = leader ?? chain[1] ?? peer;
  }
  return { peer, chain, agent, anchor };
}
