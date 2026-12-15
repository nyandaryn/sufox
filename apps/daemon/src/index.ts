/**
 * The Sufox broker process: two local sockets around one `Broker`.
 *
 *   agent.sock  any process of the user; can only ask, read its own requests and cancel them.
 *   admin.sock  the desktop UI that this broker started itself, proven by a one-time token handed to that
 *               child process over a pipe. Nothing an agent can run gets that token by asking.
 */
import { chmodSync, existsSync, readdirSync, rmSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { type AdminContext, Broker, type ExecutorPort, type OsAuthPort, openDatabase, SettingsStore } from '@sufox/core';
import { type Connection, listenRpc, type RpcServer, socketAlive } from '@sufox/ipc';
import {
  cleanEnv,
  closeNotification,
  ensurePrivateDir,
  exeOf,
  findUiBinary,
  hardenProcess,
  isAlive,
  lockInstance,
  notify,
  polkitOsAuth,
  readProc,
  resolvePaths,
  type SufoxPaths,
  systemBinary,
} from '@sufox/platform';
import { SufoxError } from '@sufox/shared';
import { ArxVault, FileVault, KeychainVault, type VaultProvider, Vaults } from '@sufox/vault';
import { adminHandler } from './admin.ts';
import { agentHandler } from './agent.ts';
import { runDoctor } from './doctor.ts';
import { SystemExecutor } from './executor.ts';

export type { DoctorItem, DoctorReport } from './doctor.ts';
export { runDoctor } from './doctor.ts';
export { SystemExecutor } from './executor.ts';

export interface DaemonOptions {
  env?: Record<string, string | undefined>;
  paths?: SufoxPaths;
  log?: (line: string) => void;
  /** Absolute path of the desktop UI binary; defaults to `sufox-desktop` next to this executable or in a system directory. */
  uiBinary?: string | null;
  // Test hooks. None of them is reachable from configuration files or the agent channel.
  executor?: ExecutorPort;
  osAuth?: OsAuthPort;
  keychain?: VaultProvider;
  sshConfigFile?: string;
  knownHostsFile?: string;
  spawnUi?: boolean;
  /** Where the Sufox Remote gate programs are; defaults to `../lib/sufox` and the directory of this executable. */
  gateDir?: string;
  /** `false` keeps the broker from posting desktop notifications (tests run on a real desktop). */
  desktopNotifications?: boolean;
}

export interface Daemon {
  broker: Broker;
  paths: SufoxPaths;
  insecureDevMode: boolean;
  stop(): Promise<void>;
}

/** Sockets where a session's ssh-agent usually listens, for a broker started without SSH_AUTH_SOCK. */
function findAuthSock(env: Record<string, string | undefined>): string | undefined {
  const candidates = [env.SSH_AUTH_SOCK];
  const rt = env.XDG_RUNTIME_DIR;
  if (rt) candidates.push(join(rt, 'ssh-agent.socket'), join(rt, 'gcr', 'ssh'), join(rt, 'keyring', 'ssh'), join(rt, 'openssh_agent'));
  return candidates.find((c): c is string => !!c && c.startsWith('/') && existsSync(c));
}

const DISPLAY_VARS = ['DISPLAY', 'WAYLAND_DISPLAY', 'XDG_RUNTIME_DIR', 'XDG_SESSION_TYPE', 'XDG_CURRENT_DESKTOP', 'DBUS_SESSION_BUS_ADDRESS', 'XAUTHORITY', 'XDG_DATA_DIRS'];

/** A broker started by systemd may predate the graphical session; ask the user manager for its display. */
async function sessionEnvironment(env: Record<string, string | undefined>): Promise<Record<string, string | undefined>> {
  const out: Record<string, string | undefined> = {};
  for (const k of DISPLAY_VARS) out[k] = env[k];
  if (out.WAYLAND_DISPLAY || out.DISPLAY) return out;
  const bin = systemBinary('systemctl');
  if (!bin) return out;
  try {
    const proc = Bun.spawn([bin, '--user', 'show-environment'], {
      stdin: 'ignore',
      stdout: 'pipe',
      stderr: 'ignore',
      env: cleanEnv({ XDG_RUNTIME_DIR: env.XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS: env.DBUS_SESSION_BUS_ADDRESS }),
    });
    const text = await new Response(proc.stdout).text();
    await proc.exited;
    for (const line of text.split('\n')) {
      const i = line.indexOf('=');
      if (i > 0 && DISPLAY_VARS.includes(line.slice(0, i)) && !out[line.slice(0, i)]) out[line.slice(0, i)] = line.slice(i + 1);
    }
  } catch {
    // no user manager: the UI cannot be started from here
  }
  return out;
}

interface UiChild {
  pid: number;
  startTime: string;
  token: string;
}

export async function startDaemon(opts: DaemonOptions = {}): Promise<Daemon> {
  const env = opts.env ?? process.env;
  const log = opts.log ?? (() => {});
  const nonDumpable = hardenProcess();
  const paths = opts.paths ?? resolvePaths(env);
  for (const dir of [paths.dataDir, paths.configDir, paths.runtimeDir, paths.keysDir]) ensurePrivateDir(dir);
  // One broker per state directory, decided before anything is touched: a second one would expire the
  // first one's requests, remove its scratch directories and write to its audit log.
  const instance = lockInstance(join(paths.dataDir, 'broker.lock'));
  if (instance.state === 'busy' || (instance.state === 'unsupported' && (await socketAlive(paths.agentSocket)))) {
    throw new SufoxError('BROKER_UNAVAILABLE', 'another Sufox broker is already running for this user');
  }
  const releaseInstance = () => {
    if (instance.state === 'locked') instance.release();
  };
  try {
    return await startLocked(opts, env, log, nonDumpable, paths, releaseInstance);
  } catch (e) {
    releaseInstance();
    throw e;
  }
}

async function startLocked(
  opts: DaemonOptions,
  env: NodeJS.ProcessEnv | Record<string, string | undefined>,
  log: (line: string) => void,
  nonDumpable: boolean,
  paths: SufoxPaths,
  releaseInstance: () => void,
): Promise<Daemon> {
  // Scratch directories of executions that a previous broker did not get to remove.
  for (const name of readdirSync(paths.runtimeDir)) if (name.startsWith('x-')) rmSync(join(paths.runtimeDir, name), { recursive: true, force: true });

  const db = openDatabase(paths.db);
  chmodSync(paths.db, 0o600);
  const stored = new SettingsStore(db).load();

  const vaults = new Vaults();
  vaults.register(opts.keychain ?? new KeychainVault());
  vaults.register(new FileVault(paths.vaultFile));
  vaults.register(new ArxVault(stored.arx));

  const authSock = findAuthSock(env);
  const executor =
    opts.executor ??
    new SystemExecutor({
      runtimeDir: paths.runtimeDir,
      authSock,
      ...(opts.sshConfigFile ? { sshConfigFile: opts.sshConfigFile } : {}),
      ...(opts.knownHostsFile ? { knownHostsFile: opts.knownHostsFile } : {}),
    });
  const osAuth = opts.osAuth ?? polkitOsAuth();

  // Development only: binaries named here are accepted on the admin channel by their path alone.
  const devTrusted = new Set((env.SUFOX_TRUSTED_UI ?? '').split(':').filter((p) => p.startsWith('/')));
  const insecureDevMode = devTrusted.size > 0;
  const uiBinary = opts.uiBinary === undefined ? findUiBinary() : opts.uiBinary;
  const spawnUi = opts.spawnUi ?? true;
  const desktopNotifications = opts.desktopNotifications ?? true;

  let uiChild: UiChild | null = null;
  let lastUiStart = 0;
  let pendingNav: { view: string; host: string | undefined } | null = null;
  const peerProbe = process.platform === 'linux';

  const uiAlive = () => uiChild !== null && isAlive(uiChild.pid, uiChild.startTime);

  const startUi = async (view: string | undefined, host: string | undefined): Promise<{ opened: boolean; detail: string }> => {
    if (!spawnUi) return { opened: false, detail: 'the desktop app is disabled for this broker' };
    if (!uiBinary) return { opened: false, detail: 'the Sufox desktop app is not installed next to the broker' };
    if (uiAlive()) return { opened: true, detail: 'already running' };
    // Bounds what a loop of `ui.open` calls can do to the desktop.
    if (Date.now() - lastUiStart < 5000) return { opened: false, detail: 'the desktop app was started a moment ago' };
    lastUiStart = Date.now();
    const session = await sessionEnvironment(env);
    if (!session.WAYLAND_DISPLAY && !session.DISPLAY) return { opened: false, detail: 'no graphical session was found for the desktop app' };
    const token = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
    try {
      const proc = Bun.spawn([uiBinary], {
        stdin: 'pipe',
        stdout: 'ignore',
        stderr: 'ignore',
        // A clean environment: nothing the broker's own starter set can load code into the UI.
        env: { ...cleanEnv({ ...session, SUFOX_HOME: env.SUFOX_HOME }), LANG: env.LANG ?? 'C.UTF-8' },
      });
      const info = readProc(proc.pid);
      if (!info) return { opened: false, detail: 'the desktop app exited at once' };
      uiChild = { pid: proc.pid, startTime: info.startTime, token };
      if (view) pendingNav = { view, host };
      proc.stdin.write(`${JSON.stringify({ token, adminSocket: paths.adminSocket })}\n`);
      await proc.stdin.end();
      proc.unref();
      void proc.exited.then(() => {
        if (uiChild?.pid === proc.pid) uiChild = null;
      });
      return { opened: true, detail: 'started' };
    } catch {
      return { opened: false, detail: 'the desktop app could not be started' };
    }
  };

  let adminServer: RpcServer | null = null;
  const subscribed = (): Connection[] => (adminServer ? [...adminServer.connections].filter((c) => c.state.get('subscribed')) : []);

  const broker = new Broker({
    db,
    vaults,
    executor,
    osAuth,
    keysDir: paths.keysDir,
    isAlive,
    insecureDevMode,
    hardening: { nonDumpable, peerCredentials: peerProbe },
    log,
    onNeedUi: () => void startUi('requests', undefined),
    gateBinary: (arch, libc) => {
      const name = `sufox-remote-linux-${arch}${libc === 'musl' ? '-musl' : ''}`;
      const self = dirname(process.execPath);
      for (const dir of opts.gateDir ? [opts.gateDir] : [join(self, '..', 'lib', 'sufox'), self]) {
        const path = join(dir, name);
        try {
          if (statSync(path).isFile()) return path;
        } catch {
          // not here
        }
      }
      return null;
    },
  });
  broker.start();

  broker.on((event, data) => {
    for (const c of subscribed()) c.event(event, data);
    if (desktopNotifications && event === 'request' && (data as { pending?: boolean }).pending && broker.getSettings().notifications) {
      // No command text here: notifications show on lock screens and in history.
      notify('Sufox: approval needed', `A request for ${(data as { host?: string }).host ?? 'a server'} is waiting in Sufox.`);
    } else if (event === 'request' && broker.status().pendingRequests === 0) {
      closeNotification();
    }
  });

  const doctor = (forAgent: boolean) => () => runDoctor({ broker, paths, osAuth, authSock, forAgent });

  const openUi = (view: string, host: string | undefined) => {
    const live = subscribed();
    if (live.length > 0) {
      for (const c of live) c.event('navigate', { view, host: host ?? null });
      return { opened: true, detail: 'shown' };
    }
    void startUi(view, host);
    return { opened: uiBinary !== null && spawnUi, detail: uiBinary ? 'starting' : 'the Sufox desktop app is not installed next to the broker' };
  };

  const agent = agentHandler({ broker, openUi, doctor: doctor(true) });
  const agentServer = await listenRpc({ path: paths.agentSocket, handle: agent });

  const refusals = new Map<string, number>();
  const refuse = (conn: Connection, why: string): never => {
    const exe = conn.peer ? exeOf(conn.peer.pid) : null;
    const key = `${exe}:${why}`;
    if (Date.now() - (refusals.get(key) ?? 0) > 60_000) {
      refusals.set(key, Date.now());
      broker.audit.append({ type: 'admin.refused', details: { why, exe, pid: conn.peer?.pid ?? null } });
      log(`admin channel refused: ${why} (${exe ?? 'unknown process'})`);
    }
    setTimeout(() => conn.close(), 10);
    throw new SufoxError('FORBIDDEN', 'the admin channel is only for the Sufox desktop app started by the broker');
  };

  const admin = adminHandler({
    broker,
    doctor: doctor(false),
    contextOf: (conn): AdminContext => ({ channel: (conn.state.get('channel') as string) ?? 'desktop', pid: conn.peer?.pid ?? null, exe: conn.peer ? exeOf(conn.peer.pid) : null }),
  });

  adminServer = await listenRpc({
    path: paths.adminSocket,
    accept(conn) {
      if (!conn.peer) return false;
      const exe = exeOf(conn.peer.pid);
      if (exe && devTrusted.has(exe)) {
        conn.state.set('authenticated', true);
        conn.state.set('channel', 'development');
      }
      return true;
    },
    async handle(conn, method, params) {
      if (!conn.state.get('authenticated')) {
        if (method !== 'admin.hello') return refuse(conn, 'not authenticated');
        const token = (params as { token?: unknown } | null)?.token;
        const child = uiChild;
        // Both must hold: the caller is the very process this broker started, and it knows the token that
        // only that process was given.
        if (!child || !conn.peer || conn.peer.pid !== child.pid || !isAlive(child.pid, child.startTime)) return refuse(conn, 'not the desktop app started by this broker');
        if (typeof token !== 'string' || token.length !== child.token.length || !crypto.timingSafeEqual(Buffer.from(token), Buffer.from(child.token))) return refuse(conn, 'wrong token');
        conn.state.set('authenticated', true);
        conn.state.set('channel', 'desktop');
        const nav = pendingNav;
        pendingNav = null;
        return { ok: true, navigate: nav, methods: admin.methods };
      }
      if (method === 'admin.hello') return { ok: true, navigate: null, methods: admin.methods };
      return admin.handle(conn, method, params);
    },
    onClose(conn) {
      if (conn.state.get('subscribed')) broker.uiConnected(-1);
    },
  });

  log(`sufox broker ready (agent ${paths.agentSocket})${insecureDevMode ? ' [INSECURE DEVELOPMENT MODE]' : ''}`);

  let stopped = false;
  return {
    broker,
    paths,
    insecureDevMode,
    async stop() {
      if (stopped) return;
      stopped = true;
      broker.stop();
      agentServer.stop();
      adminServer?.stop();
      await vaults.lockAll();
      db.close();
      releaseInstance();
    },
  };
}

/** `sufox daemon run`: stays in the foreground until it is told to stop. */
export async function runDaemon(): Promise<void> {
  const daemon = await startDaemon({ log: (line) => console.error(`[sufox] ${line}`) });
  const shutdown = () => {
    void daemon.stop().then(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  await new Promise(() => {});
}
