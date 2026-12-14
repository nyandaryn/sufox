/**
 * The two modes that keep no password, against a disposable container:
 *  - Restricted Access Mode: a dedicated key and an exact sudoers allow-list;
 *  - Sufox Remote: a server-side gate that runs only signed, single-use grants.
 * The generated setup scripts are run inside the container exactly as an administrator would run them.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { RpcClient } from '@sufox/ipc';
import { systemBinary } from '@sufox/platform';
import { type Grant, generateSigningKey, signGrant } from '@sufox/shared';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';
import { runCli } from '../helpers/mcp.ts';
import { podmanAvailable, startTarget, type TestTarget } from '../helpers/target.ts';

const GATE = join(import.meta.dir, '..', '..', 'dist', 'sufox-remote-linux-x64');
const available = podmanAvailable() && process.arch === 'x64';

function sh(cmd: string[], input?: string) {
  const r = Bun.spawnSync(cmd, input === undefined ? {} : { stdin: new TextEncoder().encode(input) });
  return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
}

describe.skipIf(!available)('password-less modes', () => {
  let t: TestTarget;
  let d: TestDaemon;
  let admin: RpcClient;
  const scratch = mkdtempSync(join(tmpdir(), 'sfx-modes-'));

  const approveNext = async (): Promise<void> => {
    for (let i = 0; i < 200; i++) {
      const list = await admin.call<{ requestId: string; specDigest: string; status: string; requiresTypedConfirmation: boolean; host: string }[]>('requests.list', { status: 'pending' });
      const p = list.find((x) => x.status === 'pending_approval');
      if (p) {
        await admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest, ...(p.requiresTypedConfirmation ? { confirmText: p.host } : {}) });
        return;
      }
      await Bun.sleep(50);
    }
    throw new Error('no request arrived');
  };

  const register = async (alias: string, sshUser: string) =>
    admin.call<{ id: string }>('hosts.register', {
      alias,
      environment: 'staging',
      hostname: '127.0.0.1',
      port: t.port,
      sshUser,
      identityFiles: [],
      identityAgent: 'none',
      hostKeys: t.target.hostKeys,
    });

  const install = (script: string, files: string[] = []) => {
    const path = join(scratch, `setup-${crypto.randomUUID().slice(0, 6)}.sh`);
    writeFileSync(path, script);
    expect(sh(['podman', 'exec', t.name, 'mkdir', '-p', '/root/setup']).code).toBe(0);
    for (const f of [path, ...files]) expect(sh(['podman', 'cp', f, `${t.name}:/root/setup/`]).code).toBe(0);
    const run = sh(['podman', 'exec', '-w', '/root/setup', t.name, 'sh', `/root/setup/${path.split('/').pop()}`]);
    if (run.code !== 0) throw new Error(`setup failed: ${run.out}${run.err}`);
    return run.out;
  };

  beforeAll(async () => {
    if (!existsSync(GATE)) {
      const build = sh([process.execPath, join(import.meta.dir, '..', '..', 'tools', 'build.ts'), 'remote', 'bun-linux-x64']);
      if (build.code !== 0) throw new Error(`gate build failed: ${build.err}`);
    }
    t = await startTarget('debian');
    d = await startTestDaemon({});
    admin = await d.admin();
  }, 300_000);

  afterAll(async () => {
    await d?.stop();
    t?.stop();
  });

  test('Restricted Access Mode: only the listed command lines run, with no password anywhere', async () => {
    const host = await register('restricted', 'sfxr');
    await admin.call('hosts.update', {
      id: host.id,
      patch: {
        mode: 'restricted',
        restrictedActions: [
          ['/usr/bin/id', '-u'],
          ['/usr/bin/touch', '/root/made-by-sufox'],
        ],
      },
    });
    const key = await admin.call<{ publicKey: string; path: string }>('hosts.generateKey', { id: host.id });
    expect(key.publicKey).toStartWith('ssh-ed25519 ');
    const setup = await admin.call<{ script: string; dedicatedKey: boolean }>('hosts.setupScript', { id: host.id });
    expect(setup.dedicatedKey).toBe(true);
    install(setup.script);
    // The host keeps its old login until the server is shown to accept the new one.
    const adopted = await admin.call<{ ok: boolean; message: string }>('hosts.adoptSetup', { id: host.id, serviceUser: 'sfxr' });
    expect(adopted).toMatchObject({ ok: true });
    const probed = await admin.call<{ probe: { sudoAuth: string; problems: string[] } }>('hosts.probe', { id: host.id });
    expect(probed.probe.problems).toEqual([]);

    const ok = runCli(['sudo', 'restricted', '--', '/usr/bin/id', '-u'], d.env);
    await approveNext();
    const res = await ok;
    expect(res.stdout).toBe('0\n');
    expect(res.code).toBe(0);

    // Refused by the broker before anyone is asked.
    for (const argv of [['/usr/bin/id'], ['/usr/bin/id', '-u', '-n'], ['id', '-u'], ['/usr/bin/cat', '/etc/shadow']]) {
      const no = await runCli(['sudo', 'restricted', '--', ...argv], d.env);
      expect(no.stderr).toContain('POLICY_DENIED');
    }
    // And by the server itself, for anyone holding the key: the sudoers rule is exact.
    const ssh = (cmd: string) =>
      sh([
        systemBinary('ssh') as string,
        '-F',
        '/dev/null',
        '-i',
        key.path,
        '-o',
        'IdentitiesOnly=yes',
        '-o',
        'IdentityAgent=none',
        '-o',
        'StrictHostKeyChecking=no',
        '-o',
        'UserKnownHostsFile=/dev/null',
        '-o',
        'LogLevel=ERROR',
        '-o',
        'BatchMode=yes',
        '-p',
        String(t.port),
        'sfxr@127.0.0.1',
        cmd,
      ]);
    expect(ssh('sudo -n /usr/bin/id -u').out).toBe('0\n');
    expect(ssh('sudo -n /usr/bin/id').code).not.toBe(0);
    expect(ssh('sudo -n /usr/bin/id -u -n').code).not.toBe(0);
    expect(ssh('sudo -n /bin/sh -c id').code).not.toBe(0);
    expect(ssh('sudo -n -v').code).toBe(0);
    const info = await runCli(['hosts', 'info', 'restricted', '--json'], d.env);
    expect(JSON.parse(info.stdout).allowedActions).toEqual([
      ['/usr/bin/id', '-u'],
      ['/usr/bin/touch', '/root/made-by-sufox'],
    ]);
  }, 120_000);

  describe('Sufox Remote', () => {
    let hostId = '';
    let keyPath = '';
    const gate = (line: string) => sh(['podman', 'exec', '-i', t.name, '/usr/local/bin/sufox-remote', 'run'], `${line}\n`);
    const reason = (r: { err: string }) => /SUFOX:[0-9a-z]+:REJECT:([A-Z_]+)/.exec(r.err)?.[1] ?? null;

    test('install with the generated script; an approved command runs through the gate as root', async () => {
      const host = await register('gated', 'sfxg');
      hostId = host.id;
      await admin.call('hosts.update', { id: host.id, patch: { mode: 'remote', remote: { audience: 'test-server-1', gatePath: '/usr/local/bin/sufox-remote' } } });
      keyPath = (await admin.call<{ path: string }>('hosts.generateKey', { id: host.id })).path;
      const setup = await admin.call<{ script: string }>('hosts.setupScript', { id: host.id });
      const gateCopy = join(scratch, 'sufox-remote');
      await Bun.write(gateCopy, Bun.file(GATE));
      const outText = install(setup.script, [gateCopy]);
      expect(outText).toContain('audience: test-server-1');
      expect(outText).toContain('interpreters and shells: refused');
      const adopted = await admin.call<{ ok: boolean; message: string }>('hosts.adoptSetup', { id: host.id, serviceUser: 'sfxg' });
      expect(adopted).toMatchObject({ ok: true });

      const run = runCli(['sudo', 'gated', '--json', '--', 'id', '-u'], d.env);
      await approveNext();
      const view = JSON.parse((await run).stdout) as { status: string; stdout: string; exitCode: number };
      expect(view.status).toBe('succeeded');
      expect(view.stdout).toBe('0\n');

      const failing = runCli(['sudo', 'gated', '--json', '--', 'ls', '/nonexistent'], d.env);
      await approveNext();
      const f = JSON.parse((await failing).stdout) as { status: string; exitCode: number; stderr: string };
      expect(f.status).toBe('failed');
      expect(f.exitCode).toBe(2);
      expect(f.stderr).toContain('No such file');
      // the test permit of the adoption check, then the two commands above
      expect(t.exec('grep -c accepted /var/log/sufox-remote.log').out.trim()).toBe('3');
    }, 120_000);

    test('the SSH key alone runs nothing: no grant, no command', async () => {
      const ssh = (cmd: string, stdin = '') =>
        sh(
          [
            systemBinary('ssh') as string,
            '-F',
            '/dev/null',
            '-i',
            keyPath,
            '-o',
            'IdentitiesOnly=yes',
            '-o',
            'IdentityAgent=none',
            '-o',
            'StrictHostKeyChecking=no',
            '-o',
            'UserKnownHostsFile=/dev/null',
            '-o',
            'LogLevel=ERROR',
            '-o',
            'BatchMode=yes',
            '-p',
            String(t.port),
            'sfxg@127.0.0.1',
            cmd,
          ],
          stdin,
        );
      const plain = ssh('id; touch /tmp/pwned');
      expect(plain.out).toBe('');
      expect(reason(plain)).toBe('NOGRANT');
      expect(t.exec('test -e /tmp/pwned').code).not.toBe(0);
      const junk = ssh('sufox-remote run', '{"g":"e30","s":"AAAA","k":"0000000000000000"}\n');
      expect(reason(junk)).toBe('UNKNOWN_KEY');
      // The account can become root only as the gate.
      expect(t.exec('su sfxg -c "sudo -n id"').code).not.toBe(0);
      expect(t.exec('su sfxg -c "sudo -n /usr/local/bin/sufox-remote check"').code).not.toBe(0);
    }, 60_000);

    test('the gate refuses replayed, expired, foreign, altered and out-of-policy grants', async () => {
      const key = generateSigningKey();
      const config = JSON.parse(t.exec('cat /etc/sufox-remote/config.json').out) as { trustedKeys: Record<string, string> };
      config.trustedKeys[key.keyId] = key.publicKey;
      expect(sh(['podman', 'exec', '-i', t.name, 'sh', '-c', 'cat > /etc/sufox-remote/config.json'], JSON.stringify(config)).code).toBe(0);
      const now = Math.floor(Date.now() / 1000);
      const make = (over: Partial<Grant> = {}): Grant => ({
        v: 1,
        aud: 'test-server-1',
        iat: now,
        exp: now + 60,
        nonce: crypto.randomUUID().replaceAll('-', ''),
        rid: 'test',
        runAs: 'root',
        argv: ['id', '-u'],
        timeoutSec: 30,
        ...over,
      });
      const line = (g: Grant, k = key) => JSON.stringify(signGrant(g, k));

      const good = make();
      const first = gate(line(good));
      expect(first.out).toBe('0\n');
      expect(first.code).toBe(0);
      expect(reason(gate(line(good)))).toBe('REPLAY');

      expect(reason(gate(line(make({ aud: 'another-server' }))))).toBe('AUDIENCE');
      expect(reason(gate(line(make({ iat: now - 600, exp: now - 540 }))))).toBe('EXPIRED');
      expect(reason(gate(line(make({ exp: now + 3600 }))))).toBe('LIFETIME');
      expect(reason(gate(line(make({ iat: now + 600, exp: now + 660 }))))).toBe('NOTYET');
      expect(reason(gate(line(make({ runAs: 'deploy' }))))).toBe('RUNAS');
      expect(reason(gate(line(make({ argv: ['sh', '-c', 'id'] }))))).toBe('INTERPRETER');
      expect(reason(gate(line(make({ argv: ['env', 'bash'] }))))).toBe('INTERPRETER');
      expect(reason(gate(line(make({ timeoutSec: 999999 }))))).toBe('TIMEOUT');
      expect(reason(gate(line(make(), generateSigningKey())))).toBe('UNKNOWN_KEY');

      const signed = signGrant(make(), key);
      const body = JSON.parse(Buffer.from(signed.g, 'base64url').toString()) as Grant;
      body.argv = ['touch', '/tmp/altered'];
      expect(reason(gate(JSON.stringify({ ...signed, g: Buffer.from(JSON.stringify(body)).toString('base64url') })))).toBe('BAD_SIGNATURE');
      expect(reason(gate('not json'))).toBe('MALFORMED');
      expect(reason(gate(''))).toBe('MALFORMED');
      expect(t.exec('test -e /tmp/altered').code).not.toBe(0);

      // A server-side allow-list narrows it further, whatever the broker signed.
      const narrowed = {
        ...config,
        policy: { runAs: ['root'], denyInterpreters: true, commands: [[{ eq: 'systemctl' }, { oneOf: ['restart', 'reload'] }, { pattern: '[a-z-]+' }]], maxTimeoutSec: 60 },
      };
      sh(['podman', 'exec', '-i', t.name, 'sh', '-c', 'cat > /etc/sufox-remote/config.json'], JSON.stringify(narrowed));
      expect(reason(gate(line(make())))).toBe('POLICY');
      // A configuration someone else could have written is not used at all.
      t.exec('chmod 666 /etc/sufox-remote/config.json');
      expect(reason(gate(line(make())))).toBe('UNSAFECONFIG');
      t.exec('chmod 644 /etc/sufox-remote/config.json');
      sh(['podman', 'exec', '-i', t.name, 'sh', '-c', 'cat > /etc/sufox-remote/config.json'], JSON.stringify(config));
      const rejected = Number(t.exec('grep -c rejected /var/log/sufox-remote.log').out.trim());
      expect(rejected).toBeGreaterThan(10);
    }, 120_000);

    test('a grant refused by the server is reported as such, and cancelling stops the remote command', async () => {
      t.exec(`sed -i 's/"test-server-1"/"renamed-server"/' /etc/sufox-remote/config.json`);
      const run = runCli(['sudo', 'gated', '--json', '--', 'id'], d.env);
      await approveNext();
      const view = JSON.parse((await run).stdout) as { status: string; error: { code: string; details?: { reason: string } } };
      expect(view.status).toBe('failed');
      expect(view.error.code).toBe('GRANT_REJECTED');
      expect(view.error.details?.reason).toBe('AUDIENCE');
      t.exec(`sed -i 's/"renamed-server"/"test-server-1"/' /etc/sufox-remote/config.json`);

      const created = JSON.parse((await runCli(['sudo', 'gated', '--json', '--wait', '0', '--', 'sleep', '300'], d.env)).stdout) as { requestId: string };
      await approveNext();
      for (let i = 0; i < 100 && t.exec('pgrep -x sleep').code !== 0; i++) await Bun.sleep(100);
      expect(t.exec('pgrep -x sleep').code).toBe(0);
      await runCli(['requests', 'cancel', created.requestId], d.env);
      const done = JSON.parse((await runCli(['requests', 'wait', created.requestId, '--json', '--wait', '20'], d.env)).stdout) as { status: string };
      expect(done.status).toBe('cancelled');
      expect(t.exec('pgrep -x sleep').code).not.toBe(0);
      expect(hostId).not.toBe('');
    }, 120_000);
  });
});
