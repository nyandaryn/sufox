/** In-memory broker with a scripted executor. No network, no SSH, no real secret store. */
import type { Operation, Outcome, ProbeResult } from '@sufox/executor';
import { SufoxError } from '@sufox/shared';
import type { PinnedHostKey } from '@sufox/ssh';
import { fingerprint } from '@sufox/ssh';
import { MemoryVault, Vaults } from '@sufox/vault';
import { type AdminContext, Broker, type ExecutorPort, type HostRecord, type OsAuthPort, openDatabase, type RunOptions, type SessionRecord } from '../src/index.ts';

export const CANARY = 'CANARY-sudo-pw-7f3a9c';
export const ADMIN: AdminContext = { channel: 'test-ui', pid: 1, exe: '/usr/bin/sufox-desktop' };
const KEY_B64 = Buffer.from('ssh-ed25519-test-key-material-0001').toString('base64');
export const HOST_KEY: PinnedHostKey = { type: 'ssh-ed25519', key: KEY_B64, fingerprint: fingerprint(KEY_B64) };

export interface Call {
  host: HostRecord;
  op: Operation;
  secret: string | null;
}

export class FakeExecutor implements ExecutorPort {
  calls: Call[] = [];
  /** Decides what a run returns. Default: success, and the password is requested like the real wrapper would. */
  handler: (call: Call, opts: RunOptions) => Promise<Outcome> | Outcome = () => ok();
  needsPassword = true;
  probeResult: ProbeResult = probe();
  generated: string[] = [];

  async run(host: HostRecord, op: Operation, opts: RunOptions): Promise<Outcome> {
    let secret: string | null = null;
    const wantsSecret = this.needsPassword && (op.type === 'sudo' || op.type === 'file' || op.type === 'credential_test') && (op.type === 'credential_test' || op.auth === 'pw');
    if (wantsSecret && opts.secret) {
      const bytes = await opts.secret();
      secret = new TextDecoder().decode(bytes);
      bytes.fill(0);
    }
    const call = { host, op, secret };
    this.calls.push(call);
    const out = await this.handler(call, opts);
    if (secret !== null && (out.kind !== 'not_started' || out.passwordSent)) out.passwordSent = true;
    return out;
  }

  async probe(): Promise<ProbeResult> {
    return structuredClone(this.probeResult);
  }
  async scanKeys(): Promise<PinnedHostKey[]> {
    return [HOST_KEY];
  }
  async knownHosts(_h: string, _p: number, keys: readonly PinnedHostKey[]) {
    return Object.fromEntries(keys.map((k) => [k.fingerprint, 'match' as const]));
  }
  discover() {
    return { aliases: [{ alias: 'web', file: '/home/u/.ssh/config', line: 1 }], patterns: [], notes: [], files: [] };
  }
  async resolve(alias: string) {
    return { alias, hostname: '10.0.0.5', port: 22, user: 'deploy', identityFiles: ['/home/u/.ssh/id_ed25519'], certificateFiles: [], identityAgent: 'env', features: [], supported: true };
  }
  async generateKey(path: string): Promise<string> {
    this.generated.push(path);
    return 'ssh-ed25519 AAAATEST sufox';
  }
  uploads: string[] = [];
  async upload(_h: HostRecord, localPath: string, name: string) {
    this.uploads.push(localPath);
    return { dir: '/tmp/sufox-setup.abcdef', path: `/tmp/sufox-setup.abcdef/${name}`, sha256: 'f'.repeat(64) };
  }
}

export function ok(stdout = 'done\n', exitCode = 0): Outcome {
  return { kind: 'completed', exitCode, stdout, stderr: '', truncated: false, durationMs: 5, passwordSent: false, flags: [] };
}
export function notStarted(code: ConstructorParameters<typeof SufoxError>[0], passwordSent = false): Outcome {
  return { kind: 'not_started', error: new SufoxError(code, `fake ${code}`), passwordSent, durationMs: 3 };
}
export function unknown(): Outcome {
  return { kind: 'unknown', error: new SufoxError('EXECUTION_UNKNOWN', 'link lost'), stdout: 'partial', stderr: '', truncated: false, passwordSent: true, durationMs: 9 };
}
export function probe(over: Partial<ProbeResult> = {}): ProbeResult {
  return {
    quotingOk: true,
    printfBuiltin: true,
    remoteUid: 1000,
    remoteUser: 'deploy',
    os: 'Linux',
    sudoPath: '/usr/bin/sudo',
    sudoRootOwned: true,
    sudoVersion: '1.9.15',
    sudoAuth: 'password',
    problems: [],
    warnings: [],
    probedAt: new Date(0).toISOString(),
    ...over,
  };
}

export class FakeOsAuth implements OsAuthPort {
  answer: 'ok' | 'denied' | 'unavailable' = 'ok';
  present = true;
  asked: string[] = [];
  async available() {
    return this.present;
  }
  async verify(message: string) {
    this.asked.push(message);
    return this.answer;
  }
}

export interface World {
  broker: Broker;
  exec: FakeExecutor;
  vaults: Vaults;
  keychain: MemoryVault;
  osAuth: FakeOsAuth;
  clock: { now: number };
  alive: Set<number>;
  session(pid?: number, name?: string): SessionRecord;
  addHost(alias?: string, over?: { environment?: 'development' | 'staging' | 'production' | 'other'; password?: string | null }): Promise<string>;
  db: ReturnType<typeof openDatabase>;
  restart(): Broker;
}

export function world(): World {
  const db = openDatabase(':memory:');
  const vaults = new Vaults();
  const keychain = new MemoryVault('keychain');
  vaults.register(keychain);
  const exec = new FakeExecutor();
  const osAuth = new FakeOsAuth();
  const clock = { now: Date.UTC(2026, 0, 1, 12, 0, 0) };
  const alive = new Set<number>();
  const make = () =>
    new Broker({
      db,
      vaults,
      executor: exec,
      osAuth,
      keysDir: '/nonexistent/keys',
      now: () => clock.now,
      isAlive: (pid) => alive.has(pid),
    });
  const w: World = {
    broker: make(),
    exec,
    vaults,
    keychain,
    osAuth,
    clock,
    alive,
    db,
    session(pid = 4000, name = 'claude') {
      alive.add(pid);
      const p = (id: number, comm: string) => ({ pid: id, exe: `/usr/bin/${comm}`, comm });
      return w.broker.resolveSession(
        { peer: p(pid + 1, 'sufox'), chain: [p(pid + 1, 'sufox'), p(pid, name)], agent: { name: 'Claude Code' }, anchor: { pid, startTime: `st-${pid}` } },
        { kind: 'mcp', name: 'whatever-the-client-says' },
      );
    },
    async addHost(alias = 'web', over = {}) {
      const view = await w.broker.adminRegisterHost(
        { alias, hostname: '10.0.0.5', port: 22, sshUser: 'deploy', identityFiles: ['/home/u/.ssh/id_ed25519'], hostKeys: [HOST_KEY], environment: over.environment ?? 'staging' },
        ADMIN,
      );
      if (over.password !== null) await w.broker.adminSetCredential(view.id, 'keychain', over.password ?? CANARY, ADMIN);
      return view.id;
    },
    restart() {
      w.broker.stop();
      w.broker = make();
      w.broker.start();
      return w.broker;
    },
  };
  return w;
}

/** Lets queued microtasks and the detached `execute()` promise settle. */
export async function settle(times = 6): Promise<void> {
  for (let i = 0; i < times; i++) await new Promise((r) => setTimeout(r, 0));
}
