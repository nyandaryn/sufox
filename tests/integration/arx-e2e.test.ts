/**
 * Arx as the source of a sudo password, end to end: a real Arx server (from a local checkout, with a
 * throwaway data directory and account), a real broker and a container target. The password lives only in
 * Arx; Sufox stores a link to the item.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import type { RpcClient } from '@sufox/ipc';
import { type ArxTestAccount, type ArxTestServer, arxAvailable, loginItem, startArxServer } from '../helpers/arx.ts';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';
import { runCli } from '../helpers/mcp.ts';
import { podmanAvailable, startTarget, type TestTarget } from '../helpers/target.ts';

const available = arxAvailable() && podmanAvailable();

describe.skipIf(!available)('Arx-backed host, end to end', () => {
  let arx: ArxTestServer;
  let account: ArxTestAccount;
  let t: TestTarget;
  let d: TestDaemon;
  let admin: RpcClient;
  let hostId = '';
  let itemId = '';
  const email = `sufox-e2e-${crypto.randomUUID().slice(0, 8)}@example.test`;
  const master = 'e2e master password ✓ long enough';

  const approveNext = async () => {
    for (let i = 0; i < 200; i++) {
      const list = await admin.call<{ requestId: string; specDigest: string; status: string }[]>('requests.list', { status: 'pending' });
      const p = list.find((x) => x.status === 'pending_approval');
      if (p) return admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest });
      await Bun.sleep(50);
    }
    throw new Error('no request arrived');
  };

  beforeAll(async () => {
    [arx, t] = await Promise.all([startArxServer(), startTarget('debian')]);
    account = await arx.createAccount(email, master);
    itemId = await account.putItem(loginItem('test target', 'deploy', t.password));
    await account.putItem(loginItem('unrelated', 'someone', 'unrelated-secret-value'));
    d = await startTestDaemon({});
    admin = await d.admin();
    const host = await admin.call<{ id: string }>('hosts.register', {
      alias: 'arxhost',
      environment: 'staging',
      hostname: '127.0.0.1',
      port: t.port,
      sshUser: 'deploy',
      identityFiles: [t.keyFile],
      identityAgent: 'none',
      hostKeys: t.target.hostKeys,
    });
    hostId = host.id;
  }, 240_000);

  afterAll(async () => {
    await d?.stop();
    t?.stop();
    arx?.stop();
  });

  test('configure, sign in, search without secrets, link an item', async () => {
    await admin.call('vaults.arxConfigure', { config: { serverUrl: arx.url, email } });
    const before = await admin.call<{ id: string; locked: boolean; configured: boolean }[]>('vaults.status');
    expect(before.find((v) => v.id === 'arx')).toMatchObject({ configured: true, locked: true });
    await expect(admin.call('vaults.arxLogin', { masterPassword: 'wrong password' })).rejects.toMatchObject({ code: 'AUTH_FAILED' });
    await admin.call('vaults.arxLogin', { masterPassword: master });

    const found = await admin.call<{ id: string; name: string; username: string }[]>('vaults.arxSearch', { query: 'target' });
    expect(found.map((f) => f.name)).toEqual(['test target']);
    const all = JSON.stringify(await admin.call('vaults.arxSearch', { query: '' }));
    expect(all).not.toContain('unrelated-secret-value');
    expect(all).not.toContain(t.password.split(' ')[0] as string);

    const linked = await admin.call<{ credential: { provider: string; label: string; state: string; ref: string } }>('credentials.linkArx', { hostId, itemId: found[0]?.id, field: null });
    expect(linked.credential.provider).toBe('arx');
    expect(linked.credential.label).toContain('test target');
    expect(linked.credential.state).toBe('untested');
    expect((await admin.call<{ ok: boolean }>('credentials.test', { hostId })).ok).toBe(true);
  }, 60_000);

  test('sudo runs with the password read from Arx; nothing of it is stored by Sufox', async () => {
    const run = runCli(['sudo', 'arxhost', '--', 'id', '-u'], d.env);
    await approveNext();
    const res = await run;
    expect(res.stdout).toBe('0\n');
    const head = t.password.split(' ')[0] as string;
    expect(res.stdout + res.stderr).not.toContain(head);
    // Neither the database nor the vault file holds the password or the master password.
    const db = readFileSync(d.daemon.paths.db).toString('latin1');
    expect(db).not.toContain(head);
    expect(db).not.toContain('e2e master password');
    expect(JSON.stringify(await admin.call('audit.query', { limit: 500 }))).not.toContain(head);
  }, 60_000);

  test('a password rotated in Arx is used on the next request without touching Sufox', async () => {
    const rotated = `Rotated-${crypto.randomUUID().slice(0, 12)}`;
    t.exec(`printf 'deploy:%s\\n' '${rotated}' | chpasswd`);
    await account.updateItem(itemId, loginItem('test target', 'deploy', rotated));
    const run = runCli(['sudo', 'arxhost', '--', 'id', '-u'], d.env);
    await approveNext();
    const res = await run;
    expect(res.stdout).toBe('0\n');
    expect(res.stdout + res.stderr).not.toContain(rotated);
  }, 60_000);

  test('locked Arx fails closed: no prompt in the agent channel, no fallback', async () => {
    await admin.call('vaults.lock', { id: 'arx' });
    const run = runCli(['sudo', 'arxhost', '--json', '--', 'id', '-u'], d.env);
    await approveNext();
    const view = JSON.parse((await run).stdout) as { status: string; error: { code: string } };
    expect(view.status).toBe('rejected');
    expect(view.error.code).toBe('VAULT_LOCKED');
    await admin.call('vaults.arxLogin', { masterPassword: master });
  }, 60_000);

  test('an item deleted in Arx is reported as a missing credential', async () => {
    await account.deleteItem(itemId);
    const run = runCli(['sudo', 'arxhost', '--json', '--', 'id', '-u'], d.env);
    await approveNext();
    const view = JSON.parse((await run).stdout) as { status: string; error: { code: string }; exitCode: number | null };
    // Noticed when the broker asks Arx for the secret, before anything is sent to the host.
    expect(['rejected', 'failed']).toContain(view.status);
    expect(view.error.code).toBe('CREDENTIAL_MISSING');
    expect(view.exitCode).toBeNull();
  }, 60_000);
});
