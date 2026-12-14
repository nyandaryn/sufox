/**
 * Servers kept in step with Arx, end to end: a real Arx server (a local checkout, a throwaway account),
 * a real broker and container targets. The owner only signs in to Arx; Sufox adds the servers itself.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import type { RpcClient } from '@sufox/ipc';
import { type ArxTestAccount, type ArxTestServer, arxAvailable, serverItem, startArxServer } from '../helpers/arx.ts';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';
import { runCli } from '../helpers/mcp.ts';
import { podmanAvailable, startTarget, type TestTarget } from '../helpers/target.ts';

const available = arxAvailable() && podmanAvailable();

interface Host {
  id: string;
  alias: string;
  hostname: string;
  port: number;
  verifiedAt: string | null;
  enabled: boolean;
  environment: string;
  credential: { provider: string | null; state: string };
  arx: { itemId: string; missing: boolean } | null;
}

interface SyncView {
  error: string | null;
  servers: number;
  notes: { name: string; tone: string; text: string }[];
}

describe.skipIf(!available)('servers synced from Arx, end to end', () => {
  let arx: ArxTestServer;
  let account: ArxTestAccount;
  let t: TestTarget;
  let d: TestDaemon;
  let admin: RpcClient;
  let keyedId = '';
  let plainId = '';
  const email = `sufox-sync-${crypto.randomUUID().slice(0, 8)}@example.test`;
  const master = 'sync master password ✓ long enough';

  const approveNext = async () => {
    for (let i = 0; i < 200; i++) {
      const list = await admin.call<{ requestId: string; specDigest: string; status: string; host: string }[]>('requests.list', { status: 'pending' });
      const p = list.find((x) => x.status === 'pending_approval');
      if (p) return admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest, confirmText: p.host });
      await Bun.sleep(50);
    }
    throw new Error('no request arrived');
  };
  const hosts = () => admin.call<Host[]>('hosts.list');
  const byItem = async (id: string) => (await hosts()).find((h) => h.arx?.itemId === id);

  beforeAll(async () => {
    [arx, t] = await Promise.all([startArxServer(), startTarget('debian')]);
    account = await arx.createAccount(email, master);
    const key = t.target.hostKeys[0] as { type: string; key: string };
    // The owner keeps the server's public host key in the item: Sufox can verify it without asking.
    keyedId = await account.putItem(
      serverItem(
        'test target',
        { host: '127.0.0.1', port: t.port, username: 'deploy', password: t.password },
        {
          fields: [
            { name: 'host key', value: `${key.type} ${key.key}`, hidden: false },
            { name: 'environment', value: 'staging', hidden: false },
          ],
        },
      ),
    );
    // No host key in the item: added, but waits for the fingerprint.
    plainId = await account.putItem(serverItem('same box, no key', { host: 'localhost', port: t.port, username: 'deploy', password: t.password }));
    d = await startTestDaemon({});
    admin = await d.admin();
    await admin.call('vaults.arxSyncSettings', { patch: { identityFile: t.keyFile } });
    await admin.call('vaults.arxConfigure', { config: { serverUrl: arx.url, email } });
  }, 240_000);

  afterAll(async () => {
    await d?.stop();
    t?.stop();
    arx?.stop();
  });

  test('signing in to Arx adds its servers; the one with a host key in Arx is ready to use', async () => {
    await admin.call('vaults.arxLogin', { masterPassword: master });
    const view = await admin.call<SyncView>('vaults.arxSync');
    expect(view.error).toBeNull();
    expect(view.servers).toBe(2);

    const keyed = await byItem(keyedId);
    expect(keyed).toMatchObject({ alias: 'test-target', hostname: '127.0.0.1', environment: 'staging', credential: { provider: 'arx' } });
    expect(keyed?.verifiedAt).not.toBeNull();
    const plain = await byItem(plainId);
    expect(plain).toMatchObject({ alias: 'same-box-no-key', environment: 'production', verifiedAt: null });

    const run = runCli(['sudo', 'test-target', '--', 'id', '-u'], d.env);
    await approveNext();
    const res = await run;
    expect(res.stdout).toBe('0\n');
    expect(res.stdout + res.stderr).not.toContain(t.password.split(' ')[0] as string);
  }, 90_000);

  test('a server without a host key in Arx refuses requests until the fingerprint is compared', async () => {
    const res = await runCli(['sudo', 'same-box-no-key', '--json', '--', 'id', '-u'], d.env);
    expect(res.code).not.toBe(0);
    const plain = await byItem(plainId);
    await admin.call('hosts.reverify', { id: plain?.id, hostname: 'localhost', port: t.port, sshUser: 'deploy', identityFiles: [t.keyFile], identityAgent: 'none', hostKeys: t.target.hostKeys });
    const run = runCli(['sudo', 'same-box-no-key', '--', 'id', '-u'], d.env);
    await approveNext();
    expect((await run).stdout).toBe('0\n');
  }, 90_000);

  test('an item moved to the trash in Arx disables its server; restoring it brings it back', async () => {
    const key = t.target.hostKeys[0] as { type: string; key: string };
    const fields = [
      { name: 'host key', value: `${key.type} ${key.key}`, hidden: false },
      { name: 'environment', value: 'staging', hidden: false },
    ];
    await account.updateItem(keyedId, serverItem('test target', { host: '127.0.0.1', port: t.port, username: 'deploy', password: t.password }, { fields, trashedAt: new Date().toISOString() }));
    await admin.call('vaults.arxSync');
    expect(await byItem(keyedId)).toMatchObject({ enabled: false, arx: { missing: true } });
    const res = await runCli(['sudo', 'test-target', '--json', '--', 'id', '-u'], d.env);
    expect(res.code).not.toBe(0);

    await account.updateItem(keyedId, serverItem('test target', { host: '127.0.0.1', port: t.port, username: 'deploy', password: t.password }, { fields }));
    await admin.call('vaults.arxSync');
    expect(await byItem(keyedId)).toMatchObject({ enabled: true, arx: { missing: false } });
  }, 60_000);
});
