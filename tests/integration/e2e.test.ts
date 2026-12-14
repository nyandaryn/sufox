/**
 * End to end against a disposable container: real broker, real OpenSSH, real sudo; the CLI and the MCP
 * adapter run as separate processes, and a test admin client plays the desktop app.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { RpcClient } from '@sufox/ipc';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';
import { runCli, startMcp } from '../helpers/mcp.ts';
import { podmanAvailable, startTarget, type TestTarget } from '../helpers/target.ts';

const available = podmanAvailable();

interface PendingView {
  requestId: string;
  specDigest: string;
  display: string;
  kind: string;
  risk: { level: string };
  requiresTypedConfirmation: boolean;
}

describe.skipIf(!available)('end to end', () => {
  let t: TestTarget;
  let d: TestDaemon;
  let admin: RpcClient;
  let hostId = '';
  const head = () => t.password.split(' ')[0] as string;

  /** Plays the human: waits for the next pending request and approves it. */
  const approveNext = async (extra: Record<string, unknown> = {}, match?: (p: PendingView) => boolean): Promise<PendingView> => {
    for (let i = 0; i < 200; i++) {
      const list = await admin.call<PendingView[]>('requests.list', { status: 'pending' });
      const p = list.find((x) => (x as unknown as { status: string }).status === 'pending_approval' && (!match || match(x)));
      if (p) {
        await admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest, ...extra });
        return p;
      }
      await Bun.sleep(50);
    }
    throw new Error('no request arrived');
  };

  beforeAll(async () => {
    t = await startTarget('debian');
    const dir = mkdtempSync(join(tmpdir(), 'sfx-cfg-'));
    const config = join(dir, 'config');
    writeFileSync(config, `Host testweb\n  HostName 127.0.0.1\n  Port ${t.port}\n  User deploy\n  IdentityFile ${t.keyFile}\n  IdentityAgent none\n\nHost *\n  ServerAliveInterval 30\n`);
    d = await startTestDaemon({ sshConfigFile: config, knownHostsFile: join(dir, 'known_hosts') });
    admin = await d.admin();
  }, 180_000);

  afterAll(async () => {
    await d?.stop();
    t?.stop();
  });

  test('import from the SSH configuration: discover, inspect, verify, probe', async () => {
    const found = await admin.call<{ aliases: { alias: string }[]; patterns: string[] }>('hosts.discover');
    expect(found.aliases.map((a) => a.alias)).toEqual(['testweb']);
    const seen = await admin.call<{
      effective: { hostname: string; port: number; user: string; identityFiles: string[]; identityAgent: string; supported: boolean };
      keys: { type: string; key: string; fingerprint: string; known: string }[];
    }>('hosts.inspect', { alias: 'testweb' });
    expect(seen.effective.port).toBe(t.port);
    expect(seen.effective.user).toBe('deploy');
    expect(seen.effective.supported).toBe(true);
    const ed = seen.keys.find((k) => k.type === 'ssh-ed25519');
    // The key the scan shows is the one the container really has: this is what the human compares.
    expect(ed?.key).toBe(t.target.hostKeys[0]?.key as string);
    expect(ed?.known).toBe('unknown');

    const host = await admin.call<{ id: string; probe: { problems: string[]; sudoAuth: string; sudoPath: string; quotingOk: boolean }; sudoPath: string; bound: boolean }>('hosts.register', {
      alias: 'testweb',
      environment: 'staging',
      hostname: seen.effective.hostname,
      port: seen.effective.port,
      sshUser: seen.effective.user,
      identityFiles: seen.effective.identityFiles,
      identityAgent: seen.effective.identityAgent,
      hostKeys: [ed],
      sourceAlias: 'testweb',
    });
    hostId = host.id;
    expect(host.probe.problems).toEqual([]);
    expect(host.probe.quotingOk).toBe(true);
    expect(host.probe.sudoAuth).toBe('password');
    expect(host.sudoPath).toBe('/usr/bin/sudo');
    expect(host.bound).toBe(true);

    await admin.call('credentials.set', { hostId, provider: 'keychain', secret: t.password });
    const tested = await admin.call<{ ok: boolean; passwordNeeded: boolean; sharedCache: boolean }>('credentials.test', { hostId });
    expect(tested.ok).toBe(true);
    expect(tested.passwordNeeded).toBe(true);
    expect(tested.sharedCache).toBe(false);
  }, 60_000);

  test('CLI: sudo waits for approval, runs as root, prints only the command output', async () => {
    const run = runCli(['sudo', 'testweb', '--reason', 'check identity', '--', 'id', '-u'], d.env);
    const p = await approveNext();
    expect(p.display).toBe('id -u');
    const res = await run;
    expect(res.code).toBe(0);
    expect(res.stdout).toBe('0\n');
    expect(res.stdout + res.stderr).not.toContain(head());
    expect(res.stderr).toContain('waiting for approval');
  }, 60_000);

  test('CLI: exec runs as the SSH user; the remote exit status and denials map to exit codes', async () => {
    const run = runCli(['exec', 'testweb', '--json', '--', 'id', '-un'], d.env);
    await approveNext();
    const res = await run;
    const view = JSON.parse(res.stdout) as { status: string; stdout: string; exitCode: number };
    expect(view.status).toBe('succeeded');
    expect(view.stdout).toBe('deploy\n');

    const failing = runCli(['sudo', 'testweb', '--', 'ls', '/nonexistent-path'], d.env);
    await approveNext();
    const f = await failing;
    expect(f.code).toBe(2);
    expect(f.stderr).toContain('No such file');

    const shell = await runCli(['sudo', 'testweb', '--', 'bash', '-c', 'id'], d.env);
    expect(shell.code).toBe(65);
    expect(shell.stderr).toContain('POLICY_DENIED');

    const denied = runCli(['sudo', 'testweb', '--', 'systemctl', 'restart', 'nginx'], d.env);
    for (let i = 0; i < 100; i++) {
      const list = await admin.call<PendingView[]>('requests.list', { status: 'pending' });
      if (list[0]) {
        await admin.call('requests.deny', { id: list[0].requestId, note: 'not now' });
        break;
      }
      await Bun.sleep(50);
    }
    const dn = await denied;
    expect(dn.code).toBe(65);
    expect(dn.stderr).toContain('APPROVAL_DENIED');

    const unknown = await runCli(['sudo', 'nope', '--', 'id'], d.env);
    expect(unknown.code).not.toBe(0);
    expect(unknown.stderr).toContain('HOST_NOT_FOUND');
    expect((await runCli(['hosts', 'list'], d.env)).stdout).toContain('testweb');
    expect((await runCli(['doctor', '--json'], d.env)).stdout).toContain('"items"');
  }, 90_000);

  test('arguments reach the remote command byte for byte, through the login shell and sudo', async () => {
    const nasty = ['a b', "it's", '$(id)', '`id`', ';rm -rf /', '*', 'x\ny', '"q"', '\\', '-n', '', 'ünï'];
    const run = runCli(['sudo', 'testweb', '--json', '--', 'printf', '[%s]', ...nasty], d.env);
    await approveNext();
    const view = JSON.parse((await run).stdout) as { stdout: string };
    expect(view.stdout).toBe(nasty.map((a) => `[${a}]`).join(''));
  }, 60_000);

  test('MCP: the tool list has no secret or approval tools; sudo_exec and write_file work end to end', async () => {
    const mcp = await startMcp(d.env);
    try {
      const tools = await mcp.listTools();
      const names = tools.map((x) => x.name).sort();
      expect(names).toEqual(['batch_status', 'cancel_request', 'exec', 'get_host_info', 'list_hosts', 'list_permissions', 'request_status', 'sudo_batch', 'sudo_exec', 'write_file']);
      expect(names.some((n) => /password|secret|approve|deny|credential|unlock/i.test(n))).toBe(false);

      const hosts = await mcp.call('list_hosts', {});
      expect(JSON.stringify(hosts.structuredContent)).toContain('testweb');

      const call = mcp.call('sudo_exec', { host: 'testweb', command: 'cat', args: ['/etc/shadow'], reason: 'test', wait_seconds: 30 });
      const p = await approveNext();
      expect(p.risk.level).not.toBe('low');
      const res = await call;
      expect(res.isError).toBeUndefined();
      expect(res.structuredContent?.status).toBe('succeeded');
      expect(String(res.structuredContent?.stdout)).toContain('root:');
      expect(JSON.stringify(res)).not.toContain(head());

      // Not waiting: the agent gets a handle and polls.
      const quick = await mcp.call('sudo_exec', { host: 'testweb', command: 'uptime', wait_seconds: 0 });
      expect(quick.structuredContent?.status).toBe('pending_approval');
      const id = quick.structuredContent?.request_id as string;
      await approveNext();
      const polled = await mcp.call('request_status', { request_id: id, wait_seconds: 20 });
      expect(polled.structuredContent?.status).toBe('succeeded');

      const write = mcp.call('write_file', { host: 'testweb', path: '/etc/sufox-test.conf', content: 'key = value\n', mode: '640', wait_seconds: 30 });
      let pendingFile: PendingView | undefined;
      for (let i = 0; i < 100 && !pendingFile; i++) {
        pendingFile = (await admin.call<PendingView[]>('requests.list', { status: 'pending' })).find((x) => x.kind === 'file_write');
        if (!pendingFile) await Bun.sleep(50);
      }
      if (!pendingFile) throw new Error('no file request');
      const preview = await admin.call<{ state: string }>('requests.filePreview', { id: pendingFile.requestId });
      expect(preview.state).toBe('new');
      await admin.call('requests.approve', { id: pendingFile.requestId, specDigest: pendingFile.specDigest, confirmText: 'testweb', fileBase: { kind: 'new' } });
      const written = await write;
      expect(written.structuredContent?.status).toBe('succeeded');
      expect(t.exec('cat /etc/sufox-test.conf; stat -c "%U %a" /etc/sufox-test.conf').out).toBe('key = value\nroot 640\n');

      // Replacing it: the approver sees the old content; a change in between is caught on the server.
      const replace = mcp.call('write_file', { host: 'testweb', path: '/etc/sufox-test.conf', content: 'key = other\n', wait_seconds: 30 });
      let second: PendingView | undefined;
      for (let i = 0; i < 100 && !second; i++) {
        second = (await admin.call<PendingView[]>('requests.list', { status: 'pending' })).find((x) => x.kind === 'file_write');
        if (!second) await Bun.sleep(50);
      }
      if (!second) throw new Error('no file request');
      const unpriv = await admin.call<{ state: string }>('requests.filePreview', { id: second.requestId });
      expect(unpriv.state).toBe('unreadable');
      const priv = await admin.call<{ state: string; content: string; sha256: string }>('requests.filePreview', { id: second.requestId, privileged: true });
      expect(priv.content).toBe('key = value\n');
      t.exec('echo "changed meanwhile" > /etc/sufox-test.conf');
      await admin.call('requests.approve', { id: second.requestId, specDigest: second.specDigest, confirmText: 'testweb', fileBase: { kind: 'existing', sha256: priv.sha256 } });
      const stale = await replace;
      expect(stale.isError).toBe(true);
      expect((stale.structuredContent?.error as { code: string } | undefined)?.code).toBe('FILE_CHANGED');
      expect(t.exec('cat /etc/sufox-test.conf').out).toBe('changed meanwhile\n');

      const denied = await mcp.call('sudo_exec', { host: 'testweb', command: 'sh', args: ['-c', 'id'] });
      expect(denied.isError).toBe(true);
      expect((denied.structuredContent?.error as { code: string } | undefined)?.code).toBe('POLICY_DENIED');
    } finally {
      mcp.stop();
    }
  }, 120_000);

  test('batch through the CLI: one approval, ordered, stops at the failure', async () => {
    const plan = JSON.stringify({
      commands: [
        { command: 'touch', args: ['/root/one'] },
        { command: 'ls', args: ['/nonexistent'] },
        { command: 'touch', args: ['/root/three'] },
      ],
      reason: 'batch test',
    });
    const run = runCli(['batch', 'testweb', '--json'], d.env, plan);
    let batchId = '';
    for (let i = 0; i < 100 && !batchId; i++) {
      const list = await admin.call<{ batchId: string | null }[]>('requests.list', { status: 'pending' });
      batchId = list.find((x) => x.batchId)?.batchId ?? '';
      if (!batchId) await Bun.sleep(50);
    }
    const b = await admin.call<{ digest: string; items: { requestId: string }[] }>('batches.get', { id: batchId });
    await admin.call('batches.decide', { id: batchId, digest: b.digest, approve: b.items.map((i) => i.requestId) });
    const res = await run;
    const view = JSON.parse(res.stdout) as { status: string; items: { status: string }[] };
    expect(view.status).toBe('stopped');
    expect(view.items.map((i) => i.status)).toEqual(['succeeded', 'failed', 'cancelled']);
    expect(res.code).toBe(2);
    expect(t.exec('ls /root').out).toBe('one\n');
  }, 60_000);

  test('a standing permission lets the same command run again without a dialog, and only that command', async () => {
    const first = runCli(['sudo', 'testweb', '--', 'id', '-g'], d.env);
    await approveNext({ permission: { ttlSec: 120, maxUses: 2 } });
    expect((await first).stdout).toBe('0\n');
    // Sessions are per terminal/agent process: the CLI calls of this test share one.
    const again = await runCli(['sudo', 'testweb', '--', 'id', '-g'], d.env);
    expect(again.code).toBe(0);
    expect(again.stdout).toBe('0\n');
    expect(again.stderr).not.toContain('waiting for approval');
    const perms = await runCli(['permissions', 'list', '--json'], d.env);
    const list = JSON.parse(perms.stdout) as { id: string; usedCount: number; active: boolean }[];
    expect(list[0]?.usedCount).toBe(1);
    expect((await runCli(['permissions', 'revoke', list[0]?.id as string], d.env)).code).toBe(0);
    const after = await runCli(['sudo', 'testweb', '--wait', '1', '--', 'id', '-g'], d.env);
    expect(after.code).toBe(75);
    // Still waiting for a human: withdraw it so it does not sit in front of the next test.
    for (const p of await admin.call<PendingView[]>('requests.list', { status: 'pending' })) await admin.call('requests.deny', { id: p.requestId });
  }, 60_000);

  test('cancelling a running command stops it on the server', async () => {
    const created = JSON.parse((await runCli(['sudo', 'testweb', '--json', '--wait', '0', '--', 'sleep', '300'], d.env)).stdout) as { requestId: string };
    await approveNext({}, (p) => p.display === 'sleep 300');
    for (let i = 0; i < 100; i++) {
      if (t.exec('pgrep -x sleep').code === 0) break;
      await Bun.sleep(100);
    }
    expect(t.exec('pgrep -x sleep').code).toBe(0);
    expect((await runCli(['requests', 'cancel', created.requestId], d.env)).code).toBe(0);
    const done = JSON.parse((await runCli(['requests', 'wait', created.requestId, '--json', '--wait', '20'], d.env)).stdout) as { status: string; error: { code: string } };
    expect(done.status).toBe('cancelled');
    expect(t.exec('pgrep -x sleep').code).not.toBe(0);
  }, 60_000);

  test('a wrong stored password is reported once and never retried', async () => {
    await admin.call('credentials.set', { hostId, provider: 'keychain', secret: t.wrongPassword });
    const run = runCli(['sudo', 'testweb', '--', 'id'], d.env);
    await approveNext();
    const res = await run;
    expect(res.stderr).toContain('AUTH_FAILED');
    expect(res.stdout + res.stderr).not.toContain(t.wrongPassword);
    const next = await runCli(['sudo', 'testweb', '--', 'id'], d.env);
    expect(next.stderr).toContain('AUTH_FAILED');
    expect((await admin.call<PendingView[]>('requests.list', { status: 'pending' })).length).toBe(0);
    await admin.call('credentials.set', { hostId, provider: 'keychain', secret: t.password });
  }, 60_000);

  test('the audit log has the whole story and no secret', async () => {
    const events = await admin.call<{ type: string }[]>('audit.query', { limit: 1000 });
    const types = new Set(events.map((e) => e.type));
    for (const type of [
      'host.registered',
      'credential.set',
      'credential.tested',
      'request.created',
      'request.approved',
      'request.denied',
      'execution.started',
      'execution.finished',
      'permission.created',
      'permission.revoked',
      'file.previewed',
    ]) {
      expect(types.has(type)).toBe(true);
    }
    const text = JSON.stringify(events);
    expect(text).not.toContain(head());
    expect(text).not.toContain(t.wrongPassword);
    expect((await admin.call<{ ok: boolean }>('audit.verify')).ok).toBe(true);
    const history = JSON.stringify(await admin.call('requests.list', { status: 'history', limit: 500 }));
    expect(history).not.toContain(head());
  });

  test('a server that presents another host key gets nothing: no password, no command', async () => {
    t.exec('rm -f /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null 2>&1; pkill -HUP -o sshd || kill -HUP 1');
    await Bun.sleep(1500);
    const run = runCli(['sudo', 'testweb', '--json', '--', 'id'], d.env);
    await approveNext();
    const view = JSON.parse((await run).stdout) as { status: string; error: { code: string } };
    expect(view.status).toBe('failed');
    expect(view.error.code).toBe('HOST_KEY_MISMATCH');
    const last = (await admin.call<{ type: string; details: { passwordSent?: boolean } }[]>('audit.query', { type: 'execution.finished', limit: 1 }))[0];
    expect(last?.details.passwordSent).toBe(false);
  }, 60_000);
});
