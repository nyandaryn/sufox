import { afterEach, describe, expect, test } from 'bun:test';
import { statSync } from 'node:fs';
import { RpcClient } from '@sufox/ipc';
import { AGENT_METHODS, SufoxError } from '@sufox/shared';
import { CANARY, FakeExecutor, HOST_KEY } from '../../packages/core/test/harness.ts';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';

let d: TestDaemon | null = null;
afterEach(async () => {
  await d?.stop();
  d = null;
});

const code = async (p: Promise<unknown>) => {
  try {
    await p;
    return 'no-error';
  } catch (e) {
    return e instanceof SufoxError ? e.code : `other:${String(e)}`;
  }
};

async function registerHost(admin: RpcClient, alias = 'web') {
  const host = await admin.call<{ id: string }>('hosts.register', { alias, environment: 'staging', hostname: '10.0.0.5', port: 22, sshUser: 'deploy', identityFiles: [], hostKeys: [HOST_KEY] });
  await admin.call('credentials.set', { hostId: host.id, provider: 'keychain', secret: CANARY });
  return host.id;
}

describe('local channels', () => {
  test('sockets are private and the full flow works across both channels', async () => {
    d = await startTestDaemon({ executor: new FakeExecutor() });
    expect(statSync(d.daemon.paths.agentSocket).mode & 0o777).toBe(0o600);
    expect(statSync(d.daemon.paths.adminSocket).mode & 0o777).toBe(0o600);
    expect(statSync(d.daemon.paths.runtimeDir).mode & 0o777).toBe(0o700);

    const admin = await d.admin();
    const events: string[] = [];
    admin.onEvent((e) => events.push(e));
    await registerHost(admin);

    const agent = await d.agent('mcp', 'claude-code');
    const hosts = await agent.call<{ alias: string }[]>('hosts.list');
    expect(hosts.map((h) => h.alias)).toEqual(['web']);
    expect(JSON.stringify(await agent.call('hosts.get', { host: 'web' }))).not.toContain('credential');

    const created = await agent.call<{ requestId: string; status: string }>('request.create', { kind: 'sudo', host: 'web', command: 'systemctl', args: ['restart', 'nginx'], reason: 'deploy' });
    expect(created.status).toBe('pending_approval');
    const waiting = agent.call<{ status: string; stdout: string }>('request.wait', { requestId: created.requestId, waitMs: 5000 }, 0);

    const pending = await admin.call<{ requestId: string; specDigest: string; session: { identity: { status: string; claimedName: string } } }[]>('requests.list', { status: 'pending' });
    expect(pending.length).toBe(1);
    // The name the client sent is only ever a claim. "observed" appears when the kernel shows a known agent
    // binary above this test (as when an agent runs the test suite); it is never "verified".
    expect(['self-reported', 'observed']).toContain(pending[0]?.session.identity.status as string);
    expect(pending[0]?.session.identity.claimedName).toBe('claude-code');
    await admin.call('requests.approve', { id: created.requestId, specDigest: pending[0]?.specDigest });
    const done = await waiting;
    expect(done.status).toBe('succeeded');
    expect(JSON.stringify(done)).not.toContain(CANARY);
    expect(events).toContain('request');
  });

  test('the agent channel has no administrative method and rejects anything outside its list', async () => {
    d = await startTestDaemon({ executor: new FakeExecutor() });
    const admin = await d.admin();
    const hostId = await registerHost(admin);
    const agent = await d.agent();
    const created = await agent.call<{ requestId: string }>('request.create', { kind: 'sudo', host: 'web', command: 'uptime' });
    for (const [method, params] of [
      ['requests.approve', { id: created.requestId, specDigest: 'a'.repeat(64) }],
      ['approve_request', { id: created.requestId }],
      ['get_password', { host: 'web' }],
      ['credentials.set', { hostId, provider: 'keychain', secret: 'x' }],
      ['hosts.register', {}],
      ['hosts.update', { id: hostId, patch: { execPolicy: 'allow' } }],
      ['settings.update', { patch: { osAuth: 'never' } }],
      ['permissions.create', {}],
      ['broker.unlock', {}],
      ['admin.subscribe', {}],
      ['vaults.arxSearch', { query: '' }],
      ['__proto__', {}],
      ['constructor', {}],
    ] as const) {
      expect(await code(agent.call(method, params))).toBe('FORBIDDEN');
    }
    expect(AGENT_METHODS.some((m) => /approve|deny|secret|password|credential|unlock|register|settings/i.test(m))).toBe(false);
    expect((await agent.call<{ status: string }>('request.get', { requestId: created.requestId })).status).toBe('pending_approval');
  });

  test('the admin channel refuses a process that is not the desktop app started by the broker', async () => {
    d = await startTestDaemon({ executor: new FakeExecutor(), trustSelf: false });
    const c = await RpcClient.connect(d.daemon.paths.adminSocket);
    expect(await code(c.call('hosts.list'))).toBe('FORBIDDEN');
    const c2 = await RpcClient.connect(d.daemon.paths.adminSocket);
    expect(await code(c2.call('admin.hello', { token: 'guess' }))).toBe('FORBIDDEN');
    const c3 = await RpcClient.connect(d.daemon.paths.adminSocket);
    expect(await code(c3.call('requests.approve', { id: 'x', specDigest: 'a'.repeat(64) }))).toBe('FORBIDDEN');
    await new Promise((r) => setTimeout(r, 50));
    expect(c.closed).toBe(true);
    expect(d.daemon.broker.adminAuditQuery({ type: 'admin.refused' }).length).toBeGreaterThan(0);
    expect(d.daemon.insecureDevMode).toBe(false);
  });

  test('two agent connections from the same terminal share a session; malformed input is refused', async () => {
    d = await startTestDaemon({ executor: new FakeExecutor() });
    const admin = await d.admin();
    await registerHost(admin);
    const a = await d.agent();
    const b = await d.agent();
    const r = await a.call<{ requestId: string }>('request.create', { kind: 'sudo', host: 'web', command: 'uptime' });
    expect((await b.call<{ status: string }>('request.get', { requestId: r.requestId })).status).toBe('pending_approval');
    expect(await code(a.call('request.create', { kind: 'sudo', host: '../etc', command: 'uptime' }))).toBe('INVALID_REQUEST');
    expect(await code(a.call('request.create', { kind: 'root', host: 'web', command: 'uptime' }))).toBe('INVALID_REQUEST');
    expect(await code(a.call('request.create', { kind: 'sudo', host: 'web', command: 'a\0b' }))).toBe('INVALID_REQUEST');
    expect(await code(a.call('request.create', { kind: 'sudo', host: 'web', command: 'uptime', args: 'x' }))).toBe('INVALID_REQUEST');
  });

  test('a second broker for the same user refuses to start', async () => {
    d = await startTestDaemon({ executor: new FakeExecutor() });
    const { startDaemon } = await import('@sufox/daemon');
    expect(await code(startDaemon({ env: d.env, uiBinary: null, spawnUi: false, desktopNotifications: false }))).toBe('BROKER_UNAVAILABLE');
  });

  test('doctor runs on both channels', async () => {
    d = await startTestDaemon({ executor: new FakeExecutor() });
    const agent = await d.agent();
    const report = await agent.call<{ items: { id: string; status: string }[] }>('doctor.run');
    const ids = report.items.map((i) => i.id);
    expect(ids).toContain('ssh');
    expect(ids).toContain('devmode');
    expect(report.items.find((i) => i.id === 'devmode')?.status).toBe('fail');
    expect(report.items.find((i) => i.id === 'dumpable')?.status).toBe('ok');
  });
});
