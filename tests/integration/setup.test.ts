/**
 * "Set up the server": the owner lends their own login once; Sufox installs its account, key and sudo rule
 * (and the gate program for Sufox Remote) as root and switches to the new account. Against a disposable
 * container, with a login that has a sudo password, as on a real server.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { RpcClient } from '@sufox/ipc';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';
import { runCli } from '../helpers/mcp.ts';
import { podmanAvailable, startTarget, type TestTarget } from '../helpers/target.ts';

const DIST = join(import.meta.dir, '..', '..', 'dist');
const GATE = join(DIST, 'sufox-remote-linux-x64');
const available = podmanAvailable() && process.arch === 'x64';

interface SetupResult {
  ok: boolean;
  stage: string;
  message: string;
  output: string;
  host: { sshUser: string; identityFiles: string[] };
}

describe.skipIf(!available)('one-step server setup', () => {
  let t: TestTarget;
  let d: TestDaemon;
  let admin: RpcClient;

  const approveNext = async (): Promise<void> => {
    for (let i = 0; i < 200; i++) {
      const list = await admin.call<{ requestId: string; specDigest: string; status: string }[]>('requests.list', { status: 'pending' });
      const p = list.find((x) => x.status === 'pending_approval');
      if (p) {
        await admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest });
        return;
      }
      await Bun.sleep(50);
    }
    throw new Error('no request arrived');
  };
  const register = (alias: string) =>
    admin.call<{ id: string }>('hosts.register', {
      alias,
      environment: 'staging',
      hostname: '127.0.0.1',
      port: t.port,
      sshUser: 'deploy',
      identityFiles: [t.keyFile],
      identityAgent: 'none',
      hostKeys: t.target.hostKeys,
    });
  const code = async (fn: () => Promise<unknown>) => {
    try {
      await fn();
      return null;
    } catch (e) {
      return (e as { code?: string }).code ?? 'THROWN';
    }
  };
  const ownerKeys = () => t.exec('cat /home/deploy/.ssh/authorized_keys').out;

  beforeAll(async () => {
    if (!existsSync(GATE)) {
      const build = Bun.spawnSync([process.execPath, join(import.meta.dir, '..', '..', 'tools', 'build.ts'), 'remote', 'bun-linux-x64']);
      if (build.exitCode !== 0) throw new Error(`gate build failed: ${build.stderr.toString()}`);
    }
    t = await startTarget('debian');
    d = await startTestDaemon({ gateDir: DIST });
    admin = await d.admin();
  }, 300_000);

  afterAll(async () => {
    await d?.stop();
    t?.stop();
  });

  test('Sufox Remote: one call installs the gate with the owner’s login and switches to Sufox’s own account', async () => {
    const host = await register('auto-remote');
    await admin.call('hosts.update', { id: host.id, patch: { mode: 'remote', remote: { audience: 'auto-1', gatePath: '/usr/local/bin/sufox-remote' } } });
    const opts = await admin.call<{ adopted: boolean; serviceUser: string; adminUser: string; identity: { kind: string }; gatePlatforms: string[] }>('hosts.setupOptions', { id: host.id });
    expect(opts).toMatchObject({ adopted: false, serviceUser: 'sufox', adminUser: 'deploy', identity: { kind: 'current' } });
    expect(opts.gatePlatforms).toContain('linux-x64');
    const before = ownerKeys();

    // sudo asks for a password and none was given: nothing is attempted.
    const asked = await admin.call<SetupResult>('hosts.runSetup', { id: host.id, serviceUser: 'sufox', adminUser: 'deploy', identity: { kind: 'current' } });
    expect(asked).toMatchObject({ ok: false, stage: 'connect' });
    expect(asked.message).toContain('password');
    expect(t.exec('id sufox').code).not.toBe(0);

    const r = await admin.call<SetupResult>('hosts.runSetup', { id: host.id, serviceUser: 'sufox', adminUser: 'deploy', identity: { kind: 'current' }, sudoPassword: t.password }, 240_000);
    if (!r.ok) throw new Error(`${r.stage}: ${r.message}\n${r.output}`);
    expect(r.stage).toBe('done');
    expect(JSON.stringify(r)).not.toContain(t.password.split(' ')[0] as string);
    expect(r.host.sshUser).toBe('sufox');
    expect(r.host.identityFiles).toHaveLength(1);

    // The owner's own login is untouched; the new account can only start the gate; nothing is left behind.
    expect(ownerKeys()).toBe(before);
    expect(t.exec('cat /home/sufox/.ssh/authorized_keys').out).toStartWith('restrict,command="/usr/local/bin/sufox-remote exec" ssh-ed25519 ');
    expect(t.exec('ls -d /tmp/sufox-setup.* 2>/dev/null').out).toBe('');
    expect(t.exec('su sufox -c "sudo -n id"').code).not.toBe(0);
    expect(t.exec('stat -c "%U %a" /usr/local/bin/sufox-remote').out.trim()).toBe('root 755');

    const run = runCli(['sudo', 'auto-remote', '--json', '--', 'id', '-u'], d.env);
    await approveNext();
    expect(JSON.parse((await run).stdout)).toMatchObject({ status: 'succeeded', stdout: '0\n' });

    expect(await admin.call('hosts.setupOptions', { id: host.id })).toMatchObject({ adopted: true, serviceUser: 'sufox', adminUser: 'deploy' });
    const audit = await admin.call<{ type: string; details: Record<string, unknown> }[]>('audit.query', { limit: 200 });
    expect(audit.some((e) => e.type === 'host.setup' && e.details.ok === true && e.details.serviceUser === 'sufox')).toBe(true);
    expect(JSON.stringify(audit)).not.toContain(t.password.split(' ')[0] as string);

    // Running it again is safe. The host no longer carries the owner's login, so it is named explicitly.
    const again = await admin.call<SetupResult>(
      'hosts.runSetup',
      { id: host.id, serviceUser: 'sufox', adminUser: 'deploy', identity: { kind: 'file', path: t.keyFile }, sudoPassword: t.password },
      240_000,
    );
    if (!again.ok) throw new Error(`${again.stage}: ${again.message}\n${again.output}`);
    expect(ownerKeys()).toBe(before);
  }, 400_000);

  test('never takes over root, the owner’s login, or an account that has other keys', async () => {
    const host = await register('auto-guard');
    await admin.call('hosts.update', { id: host.id, patch: { mode: 'restricted', restrictedActions: [['/usr/bin/id', '-u']] } });
    const before = ownerKeys();
    const base = { id: host.id, adminUser: 'deploy', identity: { kind: 'current' }, sudoPassword: t.password };
    expect(await code(() => admin.call('hosts.runSetup', { ...base, serviceUser: 'deploy' }))).toBe('INVALID_REQUEST');
    expect(await code(() => admin.call('hosts.runSetup', { ...base, serviceUser: 'root' }))).toBe('INVALID_REQUEST');
    expect(await code(() => admin.call('hosts.setupScript', { id: host.id, serviceUser: 'root' }))).toBe('INVALID_REQUEST');

    // The hand-run script has the same guard: it stops before touching an account with someone's keys.
    const manual = await admin.call<{ script: string }>('hosts.setupScript', { id: host.id, serviceUser: 'deploy' });
    const ran = Bun.spawnSync(['podman', 'exec', '-i', t.name, 'sh', '-s'], { stdin: new TextEncoder().encode(manual.script) });
    expect(ran.exitCode).not.toBe(0);
    expect(ran.stderr.toString()).toContain('already has other SSH keys');
    expect(ownerKeys()).toBe(before);

    expect(t.exec('useradd -m other && mkdir -p /home/other/.ssh && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherPersonsKey other" > /home/other/.ssh/authorized_keys').code).toBe(0);
    const taken = await admin.call<SetupResult>('hosts.runSetup', { ...base, serviceUser: 'other' }, 120_000);
    expect(taken).toMatchObject({ ok: false, stage: 'install' });
    expect(taken.output).toContain('already has other SSH keys');
    expect(t.exec('cat /home/other/.ssh/authorized_keys').out).toContain('OtherPersonsKey');
    expect(taken.host.sshUser).toBe('deploy');

    // A wrong sudo password changes nothing and is tried once.
    const wrong = await admin.call<SetupResult>('hosts.runSetup', { ...base, serviceUser: 'sufoxr', sudoPassword: t.wrongPassword }, 120_000);
    expect(wrong).toMatchObject({ ok: false, stage: 'install' });
    expect(wrong.message).toContain('Nothing was changed');
    expect(t.exec('id sufoxr').code).not.toBe(0);
    expect(JSON.stringify(wrong)).not.toContain(t.wrongPassword.split(' ')[0] as string);
  }, 240_000);

  test('Restricted: one call installs the exact sudo rules for a new account', async () => {
    const hosts = await admin.call<{ id: string; alias: string }[]>('hosts.list');
    const host = hosts.find((h) => h.alias === 'auto-guard') as { id: string };
    const r = await admin.call<SetupResult>('hosts.runSetup', { id: host.id, serviceUser: 'sufoxr', adminUser: 'deploy', identity: { kind: 'current' }, sudoPassword: t.password }, 120_000);
    if (!r.ok) throw new Error(`${r.stage}: ${r.message}\n${r.output}`);
    expect(r.host.sshUser).toBe('sufoxr');
    expect(t.exec('cat /home/sufoxr/.ssh/authorized_keys').out).toStartWith('restrict ssh-ed25519 ');

    const ok = runCli(['sudo', 'auto-guard', '--', '/usr/bin/id', '-u'], d.env);
    await approveNext();
    expect((await ok).stdout).toBe('0\n');
    const no = await runCli(['sudo', 'auto-guard', '--', '/usr/bin/id'], d.env);
    expect(no.stderr).toContain('POLICY_DENIED');
    expect(t.exec('su sufoxr -c "sudo -n /usr/bin/id"').code).not.toBe(0);
  }, 240_000);
});

describe.skipIf(!available || !existsSync(join(DIST, 'sufox-remote-linux-x64-musl')))('one-step server setup on a musl server', () => {
  let t: TestTarget;
  let d: TestDaemon;
  let admin: RpcClient;

  beforeAll(async () => {
    t = await startTarget('alpine');
    d = await startTestDaemon({ gateDir: DIST });
    admin = await d.admin();
  }, 300_000);

  afterAll(async () => {
    await d?.stop();
    t?.stop();
  });

  test('the gate program for the server’s own platform is chosen and works', async () => {
    const host = await admin.call<{ id: string }>('hosts.register', {
      alias: 'alp',
      environment: 'staging',
      hostname: '127.0.0.1',
      port: t.port,
      sshUser: 'deploy',
      identityFiles: [t.keyFile],
      identityAgent: 'none',
      hostKeys: t.target.hostKeys,
    });
    await admin.call('hosts.update', { id: host.id, patch: { mode: 'remote', remote: { audience: 'alp-1', gatePath: '/usr/local/bin/sufox-remote' } } });
    const setup = () => admin.call<SetupResult>('hosts.runSetup', { id: host.id, serviceUser: 'sufox', adminUser: 'deploy', identity: { kind: 'current' }, sudoPassword: t.password }, 240_000);
    // A bare Alpine has no C++ runtime: the program cannot start, and the script says so before changing anything.
    if (t.exec('test -e /usr/lib/libstdc++.so.6').code !== 0) {
      const bare = await setup();
      expect(bare).toMatchObject({ ok: false, stage: 'install' });
      expect(bare.output).toContain('apk add libstdc++');
      expect(t.exec('id sufox').code).not.toBe(0);
      expect(t.exec('test -e /usr/local/bin/sufox-remote').code).not.toBe(0);
      if (t.exec('apk add --no-cache libstdc++ libgcc').code !== 0) return; // no network in this run
    }
    const r = await setup();
    if (!r.ok) throw new Error(`${r.stage}: ${r.message}\n${r.output}`);
    expect(r.host.sshUser).toBe('sufox');
    const run = runCli(['sudo', 'alp', '--json', '--', 'id', '-u'], d.env);
    for (let i = 0; i < 200; i++) {
      const p = (await admin.call<{ requestId: string; specDigest: string; status: string }[]>('requests.list', { status: 'pending' })).find((x) => x.status === 'pending_approval');
      if (p) {
        await admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest });
        break;
      }
      await Bun.sleep(50);
    }
    expect(JSON.parse((await run).stdout)).toMatchObject({ status: 'succeeded', stdout: '0\n' });
  }, 400_000);
});
