/** This computer as a host: registration and the rules that differ from a server. */
import { describe, expect, test } from 'bun:test';
import { SufoxError } from '@sufox/shared';
import { ADMIN, CANARY, HOST_KEY, settle, world } from './harness.ts';

const code = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
  } catch (e) {
    return e instanceof SufoxError ? e.code : String(e);
  }
  return 'no-error';
};

describe('this computer', () => {
  test('is usable at once, with no host key, and gets its sudo password like a server', async () => {
    const w = world();
    const view = await w.broker.adminRegisterLocal({ alias: 'local', environment: 'development' }, ADMIN);
    expect(view).toMatchObject({ kind: 'local', port: 0, hostKeys: [], mode: 'password', bound: true });
    expect(view.verifiedAt).not.toBeNull();
    await w.broker.adminSetCredential(view.id, 'keychain', CANARY, ADMIN);

    const s = w.session();
    const r = await w.broker.createCommand(s, { kind: 'sudo', host: 'local', command: 'dnf', args: ['install', '-y', 'htop'] });
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r.requestId).status).toBe('succeeded');
    expect(w.exec.calls.at(-1)?.host.kind).toBe('local');
    expect(w.exec.calls.at(-1)?.secret).toBe(CANARY);
  });

  test('only one, never verified again, never switched to a mode that needs server setup', async () => {
    const w = world();
    const view = await w.broker.adminRegisterLocal({ alias: 'local', environment: 'development' }, ADMIN);
    expect(await code(w.broker.adminRegisterLocal({ alias: 'here', environment: 'development' }, ADMIN))).toBe('INVALID_REQUEST');
    expect(await code(w.broker.adminReverifyHost(view.id, { hostname: '10.0.0.5', port: 22, sshUser: 'x', identityFiles: [], hostKeys: [HOST_KEY] }, ADMIN))).toBe('INVALID_REQUEST');
    expect(await code(w.broker.adminUpdateHost(view.id, { mode: 'remote' }, ADMIN))).toBe('INVALID_REQUEST');
    expect(await code(w.broker.adminUpdateHost(view.id, { environment: 'production' }, ADMIN))).toBe('no-error');
  });

  test('turning a server into this computer in the database breaks its binding', async () => {
    const w = world();
    const id = await w.addHost('web');
    w.db.query("UPDATE hosts SET kind = 'local' WHERE id = ?").run(id);
    expect((await w.broker.adminHostView(w.broker.hosts.byId(id) as NonNullable<ReturnType<typeof w.broker.hosts.byId>>)).bound).toBe(false);
    const s = w.session();
    const r = await w.broker.createCommand(s, { kind: 'sudo', host: 'web', command: 'id', args: [] });
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN).catch(() => {});
    await settle();
    expect(w.exec.calls.length).toBe(0);
  });
});
