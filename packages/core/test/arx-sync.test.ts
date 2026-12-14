/** Hosts kept in step with the "server" items of Arx (`Broker.syncArx`), against a scripted Arx. */
import { describe, expect, test } from 'bun:test';
import { SufoxError } from '@sufox/shared';
import { type ArxServerItem, type ArxServerList, ArxVault, parseArxLocator } from '@sufox/vault';
import { arxAlias, arxEnvironment } from '../src/arx-sync.ts';
import { ADMIN, HOST_KEY, settle, world } from './harness.ts';

const ITEM_PASSWORD = 'ARX-CANARY-sudo-91c2';
const OTHER_KEY = Buffer.from('another-host-key-material-0002').toString('base64');

class FakeArx extends ArxVault {
  items: ArxServerItem[] = [];
  open = true;
  failSync = false;
  unreadable: string[] = [];
  skipped: ArxServerList['skipped'] = [];
  otherTypes: Record<string, number> = {};
  override get unlocked() {
    return this.open;
  }
  override getConfig() {
    return { serverUrl: 'https://arx.example', email: 'owner@example.test' };
  }
  override async serverItems(): Promise<ArxServerList> {
    if (!this.open) throw new SufoxError('VAULT_LOCKED', 'locked');
    if (this.failSync) throw new SufoxError('VAULT_UNAVAILABLE', 'the Arx server is unreachable');
    return { servers: structuredClone(this.items), trashed: [], unreadable: this.unreadable, skipped: this.skipped, otherTypes: this.otherTypes, undecryptable: 0 };
  }
  override async get(locator: string): Promise<Uint8Array> {
    const { itemId } = parseArxLocator(locator);
    if (!this.items.some((i) => i.id === itemId)) throw new SufoxError('CREDENTIAL_MISSING', 'gone');
    return new TextEncoder().encode(ITEM_PASSWORD);
  }
  override async describe() {
    return null;
  }
  override async has(locator: string) {
    return this.items.some((i) => i.id === parseArxLocator(locator).itemId);
  }
  override async status() {
    return { ...(await super.status()), configured: true, locked: !this.open };
  }
}

function server(over: Partial<ArxServerItem> = {}): ArxServerItem {
  return {
    id: crypto.randomUUID(),
    name: 'Web (prod)',
    host: '10.0.0.5',
    port: 22,
    username: 'deploy',
    hasPassword: true,
    hostKeys: [],
    hostKeyFingerprints: [],
    environment: null,
    ...over,
  };
}

function setup() {
  const w = world();
  const arx = new FakeArx();
  w.vaults.register(arx);
  w.broker.start();
  const host = (alias: string) => w.broker.hosts.byAlias(alias);
  const sync = () => w.broker.adminArxSync();
  const sudo = (alias: string) => w.broker.createCommand(w.session(), { kind: 'sudo', host: alias, command: 'id', args: ['-u'] });
  return { w, arx, host, sync, sudo };
}

describe('servers from Arx', () => {
  test('when nothing can be added, the sync says why: items of other types, servers missing an account', async () => {
    const { w, arx, sync } = setup();
    arx.otherTypes = { login: 12, note: 2 };
    let view = await sync();
    expect(view.servers).toBe(0);
    expect(view.notes.find((n) => n.name === 'Arx')?.text).toContain('it has: 12 login, 2 note');
    arx.skipped = [{ id: 'srv-1', name: 'Web', why: 'it has no account (user name) in Arx: Sufox needs the account it logs in as' }];
    view = await sync();
    expect(view.notes).toContainEqual({ itemId: 'srv-1', name: 'Web', tone: 'warn', text: expect.stringContaining('not added: it has no account') });
    expect(w.broker.hosts.list()).toEqual([]);
    w.broker.stop();
  });

  test('a new item becomes an unverified host with its password linked; nothing runs until the fingerprint is compared', async () => {
    const { w, arx, host, sync, sudo } = setup();
    const item = server();
    arx.items = [item];
    const view = await sync();
    expect(view.error).toBeNull();
    expect(view.servers).toBe(1);

    const h = host('Web-prod');
    expect(h).not.toBeNull();
    expect(h).toMatchObject({ hostname: '10.0.0.5', port: 22, sshUser: 'deploy', environment: 'production', verifiedAt: null, credentialRef: `arx:${item.id}`, credentialState: 'untested' });
    expect(h?.arx).toMatchObject({ itemId: item.id, missing: false });
    expect(view.notes.some((n) => n.text.includes('compare its fingerprint'))).toBe(true);
    await expect(sudo('Web-prod')).rejects.toBeInstanceOf(SufoxError);

    // The owner compares the fingerprint: from then on the password comes from Arx.
    await w.broker.adminReverifyHost(h?.id as string, { hostname: '10.0.0.5', port: 22, sshUser: 'deploy', identityFiles: [], hostKeys: [HOST_KEY] }, ADMIN);
    const r = await sudo('Web-prod');
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest, confirmText: 'Web-prod' }, ADMIN);
    await settle();
    expect(w.exec.calls.at(-1)?.secret).toBe(ITEM_PASSWORD);

    // A second sync changes nothing and adds nothing.
    const before = JSON.stringify(w.broker.hosts.list());
    await sync();
    expect(JSON.stringify(w.broker.hosts.list())).toBe(before);
    w.broker.stop();
  });

  test('an item with the full host key is verified without asking, with only that key pinned', async () => {
    const { w, arx, host, sync } = setup();
    arx.items = [server({ name: 'demo-api', hostKeys: [{ type: HOST_KEY.type, key: HOST_KEY.key }], environment: 'staging' })];
    await sync();
    const h = host('demo-api');
    expect(h?.verifiedAt).not.toBeNull();
    expect(h?.hostKeys.map((k) => k.fingerprint)).toEqual([HOST_KEY.fingerprint]);
    expect(h?.environment).toBe('staging');
    expect((await w.broker.adminHostView(h as NonNullable<typeof h>)).bound).toBe(true);
    w.broker.stop();
  });

  test('a fingerprint in the item is matched against the server; a different key is refused', async () => {
    const { w, arx, host, sync } = setup();
    arx.items = [
      server({ name: 'good', host: 'good.example', hostKeyFingerprints: [HOST_KEY.fingerprint] }),
      server({ name: 'evil', host: 'evil.example', hostKeyFingerprints: ['SHA256:' + 'A'.repeat(43)] }),
    ];
    const view = await sync();
    expect(host('good')?.verifiedAt).not.toBeNull();
    expect(host('good')?.hostKeys).toEqual([HOST_KEY]);
    expect(host('evil')?.verifiedAt).toBeNull();
    expect(host('evil')?.hostKeys).toEqual([]);
    expect(view.notes.find((n) => n.name === 'evil')?.tone).toBe('danger');
    w.broker.stop();
  });

  test('a new address in Arx un-verifies the host and cancels what waits for it; a new account is applied', async () => {
    const { w, arx, host, sync, sudo } = setup();
    const item = server({ name: 'web', hostKeys: [{ type: HOST_KEY.type, key: HOST_KEY.key }] });
    arx.items = [item];
    await sync();
    expect(host('web')?.verifiedAt).not.toBeNull();

    item.username = 'ops';
    arx.items = [{ ...item }];
    await sync();
    expect(host('web')?.sshUser).toBe('ops');
    expect(host('web')?.verifiedAt).not.toBeNull();
    expect((await w.broker.adminHostView(host('web') as NonNullable<ReturnType<typeof host>>)).bound).toBe(true);

    const pending = await sudo('web');
    arx.items = [{ ...item, host: '10.0.0.9', hostKeys: [] }];
    await sync();
    expect(host('web')).toMatchObject({ hostname: '10.0.0.9', verifiedAt: null, hostKeys: [] });
    expect(w.broker.adminGetRequest(pending.requestId).status).toBe('cancelled');
    w.broker.stop();
  });

  test('a host the owner pointed elsewhere in Sufox is not moved by Arx', async () => {
    const { w, arx, host, sync } = setup();
    const item = server({ name: 'db' });
    arx.items = [item];
    await sync();
    const h = host('db');
    await w.broker.adminReverifyHost(h?.id as string, { hostname: 'db.internal', port: 2222, sshUser: 'deploy', identityFiles: [], hostKeys: [HOST_KEY] }, ADMIN);
    arx.items = [{ ...item, host: '10.0.0.77' }];
    const view = await sync();
    expect(host('db')).toMatchObject({ hostname: 'db.internal', port: 2222 });
    expect(host('db')?.verifiedAt).not.toBeNull();
    expect(view.notes.some((n) => n.text.includes('pointed elsewhere'))).toBe(true);
    w.broker.stop();
  });

  test('an item removed from Arx disables its host; restoring it enables the host again', async () => {
    const { w, arx, host, sync } = setup();
    const item = server({ name: 'gone' });
    arx.items = [item];
    await sync();
    arx.items = [];
    await sync();
    expect(host('gone')).toMatchObject({ enabled: false, arx: { missing: true, disabledBySync: true } });
    arx.items = [item];
    await sync();
    expect(host('gone')).toMatchObject({ enabled: true, arx: { missing: false, disabledBySync: false } });
    w.broker.stop();
  });

  test('an unreachable Arx or an unreadable item removes nothing', async () => {
    const { w, arx, host, sync } = setup();
    const item = server({ name: 'kept' });
    arx.items = [item];
    await sync();
    arx.failSync = true;
    await expect(sync()).rejects.toMatchObject({ code: 'VAULT_UNAVAILABLE' });
    expect(w.broker.arxSyncView().error).toContain('unreachable');
    expect(host('kept')?.enabled).toBe(true);
    arx.failSync = false;
    arx.items = [];
    arx.unreadable = [item.id];
    await sync();
    expect(host('kept')?.enabled).toBe(true);
    w.broker.stop();
  });

  test('a host removed in Sufox is not added again until the owner brings it back', async () => {
    const { w, arx, host, sync } = setup();
    arx.items = [server({ name: 'tmp' })];
    await sync();
    await w.broker.adminDeleteHost(host('tmp')?.id as string, ADMIN);
    const view = await sync();
    expect(host('tmp')).toBeNull();
    expect(view.ignored.map((x) => x.name)).toEqual(['tmp']);
    await w.broker.adminArxRestore(view.ignored[0]?.itemId as string, ADMIN);
    expect(host('tmp')).not.toBeNull();
    w.broker.stop();
  });

  test('a host already in Sufox at the same address is linked, keeps its name and gets the password only if it had none', async () => {
    const { w, arx, host, sync } = setup();
    await w.addHost('web', { password: null });
    await w.addHost('web2', {});
    w.db.query("UPDATE hosts SET hostname = '10.0.0.6' WHERE alias = 'web2'").run();
    const a = server({ name: 'webdemo', host: '10.0.0.5' });
    arx.items = [a];
    await sync();
    expect(w.broker.hosts.list().map((h) => h.alias)).toEqual(['web', 'web2']);
    expect(host('web')).toMatchObject({ credentialRef: `arx:${a.id}`, arx: { itemId: a.id } });
    expect((await w.broker.adminHostView(host('web') as NonNullable<ReturnType<typeof host>>)).bound).toBe(true);
    w.broker.stop();
  });

  test('pointing a host at another Arx item in the database does not let the sync move it', async () => {
    const { w, arx, host, sync } = setup();
    const a = server({ name: 'alpha', host: '10.0.0.5', hostKeys: [{ type: HOST_KEY.type, key: HOST_KEY.key }] });
    const b = server({ name: 'beta', host: '10.0.0.8', hostKeys: [{ type: 'ssh-ed25519', key: OTHER_KEY }] });
    arx.items = [a, b];
    await sync();
    // Something running as the user rewrites alpha's link to beta's item, with alpha's old address.
    const link = { ...host('alpha')?.arx, itemId: b.id, host: '10.0.0.5' };
    w.db.query("UPDATE hosts SET arx = ? WHERE alias = 'alpha'").run(JSON.stringify(link));
    w.db.query("DELETE FROM hosts WHERE alias = 'beta'").run();
    const view = await sync();
    expect(host('alpha')?.hostname).toBe('10.0.0.5');
    expect(host('alpha')?.hostKeys).toEqual([HOST_KEY]);
    expect(view.notes.some((n) => n.tone === 'danger' && n.text.includes('changed outside Sufox'))).toBe(true);
    w.broker.stop();
  });

  test('nothing is synced while the sync is off or Arx is locked, except on request', async () => {
    const { w, arx, sync } = setup();
    arx.items = [server()];
    w.broker.adminArxSyncSettings({ enabled: false }, ADMIN);
    expect((await w.broker.syncArx('timer')).servers).toBe(0);
    await expect(sync()).rejects.toMatchObject({ code: 'INVALID_REQUEST' });
    expect(w.broker.hosts.list()).toEqual([]);
    w.broker.adminArxSyncSettings({ enabled: true, environment: 'development', identityFile: '/home/u/.ssh/arx' }, ADMIN);
    await sync();
    expect(w.broker.hosts.list()[0]).toMatchObject({ environment: 'development', identityFiles: ['/home/u/.ssh/arx'] });
    arx.open = false;
    await expect(sync()).rejects.toMatchObject({ code: 'VAULT_LOCKED' });
    expect(() => w.broker.adminArxSyncSettings({ identityFile: 'relative/key' }, ADMIN)).toThrow(SufoxError);
    w.broker.stop();
  });
});

describe('names and environments', () => {
  test('aliases are made from the item name and never clash', () => {
    expect(arxAlias({ name: 'Web (prod)', host: 'x' }, new Set())).toBe('Web-prod');
    expect(arxAlias({ name: 'Сервер', host: 'srv.example.com' }, new Set())).toBe('srv.example.com');
    expect(arxAlias({ name: 'web', host: 'x' }, new Set(['web', 'web-2']))).toBe('web-3');
    expect(arxAlias({ name: '--', host: '::' }, new Set())).toBe('arx-server');
  });

  test('environments by their usual names', () => {
    expect(arxEnvironment('Prod')).toBe('production');
    expect(arxEnvironment('dev')).toBe('development');
    expect(arxEnvironment('qa')).toBeNull();
    expect(arxEnvironment(null)).toBeNull();
  });
});
