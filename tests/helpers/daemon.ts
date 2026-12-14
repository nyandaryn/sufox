/** A real broker process-in-process on temporary sockets, with a scripted executor and an in-memory keychain. */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ExecutorPort, OsAuthPort } from '@sufox/core';
import { type Daemon, startDaemon } from '@sufox/daemon';
import { RpcClient } from '@sufox/ipc';
import { resolvePaths } from '@sufox/platform';
import { MemoryVault } from '@sufox/vault';

export interface TestDaemon {
  daemon: Daemon;
  home: string;
  env: Record<string, string>;
  agent(kind?: 'cli' | 'mcp' | 'other', name?: string): Promise<RpcClient>;
  admin(): Promise<RpcClient>;
  stop(): Promise<void>;
}

export async function startTestDaemon(
  opts: { executor?: ExecutorPort; osAuth?: OsAuthPort; trustSelf?: boolean; sshConfigFile?: string; knownHostsFile?: string; realKeychain?: boolean; gateDir?: string } = {},
): Promise<TestDaemon> {
  // Unix socket paths are short: keep the directory name small.
  const home = mkdtempSync(join(tmpdir(), 'sfx-'));
  const env: Record<string, string> = { SUFOX_HOME: home };
  if (process.env.SSH_AUTH_SOCK) env.SSH_AUTH_SOCK = process.env.SSH_AUTH_SOCK;
  if (opts.trustSelf !== false) env.SUFOX_TRUSTED_UI = process.execPath;
  const daemon = await startDaemon({
    env,
    paths: resolvePaths(env),
    uiBinary: null,
    spawnUi: false,
    desktopNotifications: false,
    ...(opts.executor ? { executor: opts.executor } : {}),
    ...(opts.osAuth ? { osAuth: opts.osAuth } : {}),
    ...(opts.realKeychain ? {} : { keychain: new MemoryVault('keychain') }),
    ...(opts.sshConfigFile ? { sshConfigFile: opts.sshConfigFile } : {}),
    ...(opts.knownHostsFile ? { knownHostsFile: opts.knownHostsFile } : {}),
    ...(opts.gateDir ? { gateDir: opts.gateDir } : {}),
  });
  const clients: RpcClient[] = [];
  return {
    daemon,
    home,
    env,
    async agent(kind = 'cli', name) {
      const c = await RpcClient.connect(daemon.paths.agentSocket);
      clients.push(c);
      await c.call('hello', { client: { kind, ...(name ? { name } : {}) } });
      return c;
    },
    async admin() {
      const c = await RpcClient.connect(daemon.paths.adminSocket);
      clients.push(c);
      await c.call('admin.subscribe');
      return c;
    },
    async stop() {
      for (const c of clients) c.close();
      await daemon.stop();
      rmSync(home, { recursive: true, force: true });
    },
  };
}
