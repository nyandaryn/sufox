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

  test('plain http to a remote server is refused', () => {
    expect(() => new ArxVault({ serverUrl: 'http://arx.example.com', email })).toThrow(SufoxError);
  });
});
