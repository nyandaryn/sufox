/** The Arx vault provider against a real Arx server run from a local checkout (spec §5.2). */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { SufoxError } from '@sufox/shared';
import { ArxVault, arxLocator } from '@sufox/vault';
import { type ArxTestAccount, type ArxTestServer, arxAvailable, loginItem, startArxServer } from '../helpers/arx.ts';

const text = (b: Uint8Array) => new TextDecoder().decode(b);

describe.skipIf(!arxAvailable())('Arx vault provider', () => {
  let server: ArxTestServer;
  let account: ArxTestAccount;
  const email = `sufox-${crypto.randomUUID().slice(0, 8)}@example.test`;
  const master = 'correct horse battery staple ✓';
  let webdemoId: string;
  let fieldId: string;

  beforeAll(async () => {
    server = await startArxServer();
    account = await server.createAccount(email, master);
    webdemoId = await account.putItem(loginItem('webdemo', 'deploy', 'sudo-pass-1'));
    fieldId = await account.putItem(loginItem('demo-api', 'admin', 'login-pass', { fields: [{ name: 'sudo', value: 'field-sudo-pass', hidden: true }] }));
    await account.putItem(loginItem('trashed', 'x', 'y', { trashedAt: new Date().toISOString() }));
  }, 60_000);
  afterAll(() => server?.stop());

  test('locked until the user signs in', async () => {
    const vault = new ArxVault({ serverUrl: server.url, email });
    expect((await vault.status()).locked).toBe(true);
    await expect(vault.get(arxLocator(webdemoId))).rejects.toMatchObject({ code: 'VAULT_LOCKED' });
  });

  test('wrong master password is rejected and nothing is unlocked', async () => {
    const vault = new ArxVault({ serverUrl: server.url, email });
    await expect(vault.login('not the password')).rejects.toMatchObject({ code: 'AUTH_FAILED' });
    expect((await vault.status()).locked).toBe(true);
  });

  test('signs in, finds items without exposing secrets, reads the linked password', async () => {
    const vault = new ArxVault({ serverUrl: server.url, email });
    await vault.login(master);
    expect((await vault.status()).locked).toBe(false);

    const found = await vault.search('webd');
    expect(found.map((f) => f.name)).toEqual(['webdemo']);
    expect(JSON.stringify(found)).not.toContain('sudo-pass-1');
    expect(found[0]?.username).toBe('deploy');
    expect((await vault.search('')).map((f) => f.name)).toEqual(['demo-api', 'webdemo']);

    expect(text(await vault.get(arxLocator(webdemoId)))).toBe('sudo-pass-1');
    expect(text(await vault.get(arxLocator(fieldId, 'sudo')))).toBe('field-sudo-pass');
    await expect(vault.get(arxLocator(fieldId, 'missing'))).rejects.toMatchObject({ code: 'CREDENTIAL_MISSING' });
    await expect(vault.get(arxLocator(crypto.randomUUID()))).rejects.toMatchObject({ code: 'CREDENTIAL_MISSING' });
    await vault.lock();
  });

  test('a password changed in Arx is picked up on the next read', async () => {
    const vault = new ArxVault({ serverUrl: server.url, email });
    await vault.login(master);
    expect(text(await vault.get(arxLocator(webdemoId)))).toBe('sudo-pass-1');
    await account.updateItem(webdemoId, loginItem('webdemo', 'deploy', 'sudo-pass-2'));
    expect(text(await vault.get(arxLocator(webdemoId)))).toBe('sudo-pass-2');
    await vault.lock();
  });

  test('lock signs the session out on the server and forgets the key', async () => {
    const vault = new ArxVault({ serverUrl: server.url, email });
    await vault.login(master);
    const sessions = async () => {
      const r = await fetch(`${server.url}/api/account/sessions`, { headers: { authorization: `Bearer ${account.token}` } });
      return ((await r.json()) as { sessions: { deviceName: string }[] }).sessions.filter((s) => s.deviceName.startsWith('Sufox')).length;
    };
    expect(await sessions()).toBe(1);
    await vault.lock();
    expect(await sessions()).toBe(0);
    await expect(vault.get(arxLocator(webdemoId))).rejects.toMatchObject({ code: 'VAULT_LOCKED' });
  });

  test('a deleted item is reported as missing, not served from cache', async () => {
    const vault = new ArxVault({ serverUrl: server.url, email });
    await vault.login(master);
    const id = await account.putItem(loginItem('temp', 'u', 'p'));
    expect(text(await vault.get(arxLocator(id)))).toBe('p');
    await account.deleteItem(id);
    await expect(vault.get(arxLocator(id))).rejects.toMatchObject({ code: 'CREDENTIAL_MISSING' });
    await vault.lock();
  });

  test('a "server" item gives its password and is listed before logins', async () => {
    const now = new Date().toISOString();
    const serverId = await account.putItem({
      type: 'server',
      name: 'zeta box',
      notes: '',
      favorite: false,
      folderId: null,
      fields: [{ name: 'root', value: 'root-pass', hidden: true }],
      createdAt: now,
      updatedAt: now,
      trashedAt: null,
      server: { host: 'zeta.example', port: 2222, username: 'ops', password: 'server-sudo-pass', sshKeyId: null },
      passwordHistory: [],
    });
    const vault = new ArxVault({ serverUrl: server.url, email });
    await vault.login(master);
    const all = await vault.search('');
    expect(all[0]).toMatchObject({ id: serverId, type: 'server', name: 'zeta box', username: 'ops', uris: ['zeta.example:2222'], hasPassword: true, fields: ['root'] });
    expect((await vault.search('zeta.exam')).map((f) => f.id)).toEqual([serverId]);
    expect(JSON.stringify(all)).not.toContain('server-sudo-pass');
    expect(text(await vault.get(arxLocator(serverId)))).toBe('server-sudo-pass');
    expect(text(await vault.get(arxLocator(serverId, 'root')))).toBe('root-pass');
    await vault.lock();
  });

  test('server items are listed for the sync with their host keys and without passwords', async () => {
    const now = new Date().toISOString();
    const key = 'AAAAC3NzaC1lZDI1NTE5AAAAIBih2zk7Ryp8x6gJCv9anSBaBajg0J/mJ/ur0FZT0hNC';
    const base = { notes: '', favorite: false, folderId: null, createdAt: now, updatedAt: now, trashedAt: null, passwordHistory: [], type: 'server' };
    const keyed = await account.putItem({
      ...base,
      name: 'sync keyed',
      fields: [
        { name: 'Host key', value: `ssh-ed25519 ${key} root@keyed`, hidden: false },
        { name: 'environment', value: 'Prod', hidden: false },
      ],
      server: { host: 'keyed.example', port: 22, username: 'ops', password: 'keyed-sudo-pass', sshKeyId: null },
    });
    const binned = await account.putItem({ ...base, name: 'sync binned', fields: [], trashedAt: now, server: { host: 'binned.example', username: 'ops', password: 'p', sshKeyId: null } });
    const nameless = await account.putItem({ ...base, name: 'sync nameless', fields: [], server: { host: 'nameless.example', port: 22, username: '', password: 'p', sshKeyId: null } });
    const vault = new ArxVault({ serverUrl: server.url, email });
    await vault.login(master);
    const list = await vault.serverItems();
    expect(list.skipped).toContainEqual({ id: nameless, name: 'sync nameless', why: expect.stringContaining('no account') });
    expect(list.otherTypes.login ?? 0).toBeGreaterThan(0);
    expect(list.undecryptable).toBe(0);
    expect(list.servers.find((s) => s.id === keyed)).toEqual({
      id: keyed,
      name: 'sync keyed',
      host: 'keyed.example',
      port: 22,
      username: 'ops',
      hasPassword: true,
      hostKeys: [{ type: 'ssh-ed25519', key }],
      hostKeyFingerprints: [],
      environment: 'prod',
    });
    expect(list.trashed).toContain(binned);
    expect(list.servers.some((s) => s.name === 'webdemo')).toBe(false);
    expect(JSON.stringify(list)).not.toContain('keyed-sudo-pass');
    await vault.lock();
    await expect(vault.serverItems()).rejects.toMatchObject({ code: 'VAULT_LOCKED' });
  });

  test('plain http to a remote server is refused', () => {
    expect(() => new ArxVault({ serverUrl: 'http://arx.example.com', email })).toThrow(SufoxError);
  });
});
