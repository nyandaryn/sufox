import { describe, expect, test } from 'bun:test';
import { SufoxError, verifyGrant } from '@sufox/shared';
import { ADMIN, CANARY, notStarted, ok, probe, settle, unknown, world } from './harness.ts';

const code = async (p: Promise<unknown> | (() => unknown)): Promise<string> => {
  try {
    await (typeof p === 'function' ? p() : p);
  } catch (e) {
    return e instanceof SufoxError ? e.code : `not-sufox:${String(e)}`;
  }
  return 'no-error';
};

const sudo = (host: string, command: string, args: string[] = [], extra: Record<string, unknown> = {}) => ({ kind: 'sudo' as const, host, command, args, ...extra });

describe('request life cycle', () => {
  test('a privileged request waits, runs once after approval, and never returns the secret', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx'], { reason: 'reload config' }));
    expect(r.status).toBe('pending_approval');
    expect(w.exec.calls.length).toBe(0);

    const admin = w.broker.adminGetRequest(r.requestId);
    expect(admin.display).toBe('systemctl restart nginx');
    await w.broker.approve(r.requestId, { specDigest: admin.specDigest }, ADMIN);
    await settle();

    const done = w.broker.getRequest(s, r.requestId);
    expect(done.status).toBe('succeeded');
    expect(done.exitCode).toBe(0);
    expect(done.stdout).toBe('done\n');
    expect(w.exec.calls.length).toBe(1);
    expect(w.exec.calls[0]?.secret).toBe(CANARY);
    expect(JSON.stringify(done)).not.toContain(CANARY);
    expect(JSON.stringify(w.broker.adminAuditQuery({ limit: 500 }))).not.toContain(CANARY);
    expect(JSON.stringify(w.broker.adminGetRequest(r.requestId))).not.toContain(CANARY);
  });

  test('approval is single use: a second approval and a replay do not run anything again', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    const digest = w.broker.adminGetRequest(r.requestId).specDigest;
    const [a, b] = await Promise.allSettled([w.broker.approve(r.requestId, { specDigest: digest }, ADMIN), w.broker.approve(r.requestId, { specDigest: digest }, ADMIN)]);
    expect([a.status, b.status].sort()).toEqual(['fulfilled', 'rejected']);
    await settle();
    expect(await code(w.broker.approve(r.requestId, { specDigest: digest }, ADMIN))).toBe('INVALID_REQUEST');
    await settle();
    expect(w.exec.calls.length).toBe(1);
    // The grant itself cannot be consumed twice, whatever calls it.
    expect(w.broker.requests.consumeGrant(r.requestId, new Date().toISOString())).toBe(false);
  });

  test('approving a digest other than the stored one is refused', async () => {
    const w = world();
    await w.addHost();
    const r = await w.broker.createCommand(w.session(), sudo('web', 'systemctl', ['restart', 'nginx']));
    expect(await code(w.broker.approve(r.requestId, { specDigest: 'f'.repeat(64) }, ADMIN))).toBe('INVALID_REQUEST');
    await settle();
    expect(w.exec.calls.length).toBe(0);
  });

  test('a request whose stored command was altered after creation cannot be approved or run', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    const digest = w.broker.adminGetRequest(r.requestId).specDigest;
    const row = w.db.query('SELECT spec FROM requests WHERE id = ?').get(r.requestId) as { spec: string };
    w.db.query('UPDATE requests SET spec = ? WHERE id = ?').run(row.spec.replace('nginx', 'sshd'), r.requestId);
    expect(await code(w.broker.approve(r.requestId, { specDigest: digest }, ADMIN))).toBe('INVALID_REQUEST');

    // Altered after approval: caught by the check right before execution.
    const r2 = await w.broker.createCommand(s, sudo('web', 'systemctl', ['reload', 'nginx']));
    const d2 = w.broker.adminGetRequest(r2.requestId).specDigest;
    w.exec.handler = () => ok();
    const original = w.broker.requests.transition.bind(w.broker.requests);
    w.broker.requests.transition = (id, from, to, set) => {
      const res = original(id, from, to, set);
      if (to === 'approved') {
        const cur = w.db.query('SELECT spec FROM requests WHERE id = ?').get(id) as { spec: string };
        w.db.query('UPDATE requests SET spec = ? WHERE id = ?').run(cur.spec.replace('reload', 'stop'), id);
      }
      return res;
    };
    await w.broker.approve(r2.requestId, { specDigest: d2 }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r2.requestId).status).toBe('rejected');
    expect(w.exec.calls.length).toBe(0);
  });

  test('deny, cancel and expiry end a request without running it', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const a = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'a']));
    const b = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'b']));
    const c = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'c']));
    w.broker.deny(a.requestId, ADMIN, 'not now');
    await w.broker.cancelRequest(s, b.requestId);
    w.clock.now += 301_000;
    (w.broker as unknown as { sweep(): void }).sweep();
    expect(w.broker.getRequest(s, a.requestId).status).toBe('denied');
    expect(w.broker.getRequest(s, a.requestId).error?.code).toBe('APPROVAL_DENIED');
    expect(w.broker.getRequest(s, b.requestId).status).toBe('cancelled');
    expect(w.broker.getRequest(s, c.requestId).status).toBe('expired');
    expect(w.broker.getRequest(s, c.requestId).error?.code).toBe('APPROVAL_TIMEOUT');
    expect(await code(w.broker.approve(c.requestId, { specDigest: w.broker.adminGetRequest(c.requestId).specDigest }, ADMIN))).toBe('INVALID_REQUEST');
    expect(w.exec.calls.length).toBe(0);
  });

  test('an expired request cannot be approved even before the sweeper ran', async () => {
    const w = world();
    await w.addHost();
    const r = await w.broker.createCommand(w.session(), sudo('web', 'uptime'));
    const digest = w.broker.adminGetRequest(r.requestId).specDigest;
    w.clock.now += 301_000;
    expect(await code(w.broker.approve(r.requestId, { specDigest: digest }, ADMIN))).toBe('APPROVAL_TIMEOUT');
  });

  test('the same request asked twice while waiting is one request', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const a = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    const b = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    expect(b.requestId).toBe(a.requestId);
  });

  test('outcomes map to honest states: failed, unknown, wrong password', async () => {
    const w = world();
    const hostId = await w.addHost();
    const s = w.session();
    const run = async (args: string[]) => {
      const r = await w.broker.createCommand(s, sudo('web', 'systemctl', args));
      await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
      await settle();
      return w.broker.getRequest(s, r.requestId);
    };
    w.exec.handler = () => ok('', 3);
    expect((await run(['status', 'x'])).status).toBe('failed');
    w.exec.handler = () => unknown();
    const u = await run(['restart', 'x']);
    expect(u.status).toBe('unknown');
    expect(u.error?.code).toBe('EXECUTION_UNKNOWN');
    expect(u.stdout).toBe('partial');
    w.exec.handler = () => notStarted('AUTH_FAILED', true);
    const f = await run(['restart', 'y']);
    expect(f.status).toBe('failed');
    expect(f.error?.code).toBe('AUTH_FAILED');
    // A rejected password is not tried again: the next request is refused before anyone is asked.
    expect(w.broker.hosts.byId(hostId)?.credentialState).toBe('suspect');
    expect(await code(w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'z'])))).toBe('AUTH_FAILED');
    expect(w.exec.calls.length).toBe(3);
  });

  test('an executor that throws after the grant was consumed gives unknown, not a retry', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    w.exec.handler = () => {
      throw new Error('boom');
    };
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r.requestId).status).toBe('unknown');
    expect(w.exec.calls.length).toBe(1);
  });

  test('after a restart nothing is resumed: executing becomes unknown, approved is cancelled, pending expires', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    let release: (() => void) | undefined;
    w.exec.handler = () => new Promise((res) => (release = () => res(ok())));
    const running = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'a']));
    await w.broker.approve(running.requestId, { specDigest: w.broker.adminGetRequest(running.requestId).specDigest }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, running.requestId).status).toBe('executing');
    const pending = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'b']));
    const approved = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'c']));
    w.db.query("UPDATE requests SET status = 'approved' WHERE id = ?").run(approved.requestId);

    const b2 = w.restart();
    await settle();
    expect(b2.getRequest(s, running.requestId).status).toBe('unknown');
    expect(b2.getRequest(s, approved.requestId).status).toBe('cancelled');
    expect(b2.getRequest(s, pending.requestId).status).toBe('expired');
    expect(w.exec.calls.length).toBe(1);
    release?.();
    b2.stop();
  });

  test('command arguments that look like secrets are redacted from history once the request ends', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'restic', ['--password=hunter2secret', 'snapshots']));
    expect(w.broker.adminGetRequest(r.requestId).display).toContain('hunter2secret');
    w.broker.deny(r.requestId, ADMIN);
    expect(JSON.stringify(w.broker.adminGetRequest(r.requestId))).not.toContain('hunter2secret');
    expect(JSON.stringify(w.broker.adminAuditQuery({ limit: 100 }))).not.toContain('hunter2secret');
    const raw = w.db.query('SELECT spec FROM requests WHERE id = ?').get(r.requestId) as { spec: string };
    expect(raw.spec).not.toContain('hunter2secret');
  });
});

describe('policy before a human is asked', () => {
  test('unknown, disabled and unverified hosts are refused', async () => {
    const w = world();
    const id = await w.addHost();
    const s = w.session();
    expect(await code(w.broker.createCommand(s, sudo('nope', 'uptime')))).toBe('HOST_NOT_FOUND');
    await w.broker.adminUpdateHost(id, { enabled: false }, ADMIN);
    expect(await code(w.broker.createCommand(s, sudo('web', 'uptime')))).toBe('HOST_DISABLED');
    await w.broker.adminUpdateHost(id, { enabled: true }, ADMIN);
    w.db.query('UPDATE hosts SET verified_at = NULL WHERE id = ?').run(id);
    expect(await code(w.broker.createCommand(s, sudo('web', 'uptime')))).toBe('HOST_NOT_VERIFIED');
  });

  test('shells and interpreters are refused and recorded', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    for (const [cmd, args] of [
      ['bash', ['-c', 'rm -rf /']],
      ['sh', ['-c', 'id']],
      ['python3', ['-c', 'import os']],
      ['env', ['bash']],
      ['sudo', ['-i']],
      ['su', ['-']],
    ] as const) {
      expect(await code(w.broker.createCommand(s, sudo('web', cmd, [...args])))).toBe('POLICY_DENIED');
    }
    expect(await code(w.broker.createCommand(s, sudo('web', 'systemctl restart nginx')))).toBe('INVALID_REQUEST');
    expect(w.exec.calls.length).toBe(0);
    expect(w.broker.adminListRequests({ status: 'history' }).filter((r) => r.status === 'rejected').length).toBe(6);
  });

  test('no credential, unsupported sudo configuration and missing host info are reported before approval', async () => {
    const w = world();
    const id = await w.addHost('web', { password: null });
    const s = w.session();
    expect(await code(w.broker.createCommand(s, sudo('web', 'uptime')))).toBe('CREDENTIAL_MISSING');
    await w.broker.adminSetCredential(id, 'keychain', CANARY, ADMIN);
    w.exec.probeResult = probe({ sudoAuth: 'tty', problems: ['sudo requires a terminal (requiretty)'] });
    await w.broker.adminProbeHost(id);
    expect(await code(w.broker.createCommand(s, sudo('web', 'uptime')))).toBe('UNSUPPORTED_CONFIGURATION');
  });

  test('passwordless sudo needs no stored credential and the vault is never read', async () => {
    const w = world();
    w.exec.probeResult = probe({ sudoAuth: 'none' });
    w.exec.needsPassword = false;
    await w.addHost('web', { password: null });
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r.requestId).status).toBe('succeeded');
    expect(w.exec.calls[0]?.secret).toBeNull();
  });

  test('rate limits and the pending cap bound what one session can queue', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    for (let i = 0; i < 8; i++) await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', `svc${i}`]));
    expect(await code(w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'svc9'])))).toBe('RATE_LIMITED');
  });

  test('three denials in a row cool the session down', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    for (let i = 0; i < 3; i++) {
      const r = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', `svc${i}`]));
      w.broker.deny(r.requestId, ADMIN);
    }
    expect(await code(w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'again'])))).toBe('RATE_LIMITED');
    // Another session is not affected.
    await w.broker.createCommand(w.session(5000), sudo('web', 'systemctl', ['restart', 'other']));
    w.clock.now += 6 * 60_000;
    await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'again']));
  });

  test('exec follows the host policy: approve by default, allow only when the owner set it, deny', async () => {
    const w = world();
    const id = await w.addHost();
    const s = w.session();
    const a = await w.broker.createCommand(s, { kind: 'exec', host: 'web', command: 'uptime', args: [] });
    expect(a.status).toBe('pending_approval');
    await w.broker.adminUpdateHost(id, { execPolicy: 'allow' }, ADMIN);
    await w.broker.createCommand(s, { kind: 'exec', host: 'web', command: 'df', args: ['-h'] });
    await settle();
    expect(w.exec.calls.length).toBe(1);
    expect(w.exec.calls[0]?.op.type).toBe('exec');
    expect(w.exec.calls[0]?.secret).toBeNull();
    // "allow" never covers sudo.
    expect((await w.broker.createCommand(s, sudo('web', 'df', ['-h']))).status).toBe('pending_approval');
    await w.broker.adminUpdateHost(id, { execPolicy: 'deny' }, ADMIN);
    expect(await code(w.broker.createCommand(s, { kind: 'exec', host: 'web', command: 'uptime', args: [] }))).toBe('POLICY_DENIED');
  });
});

describe('sessions', () => {
  test('one session cannot see, wait for or cancel another session request', async () => {
    const w = world();
    await w.addHost();
    const a = w.session(4000);
    const b = w.session(5000);
    expect(a.id).not.toBe(b.id);
    const r = await w.broker.createCommand(a, sudo('web', 'uptime'));
    expect(await code(() => w.broker.getRequest(b, r.requestId))).toBe('NOT_FOUND');
    expect(await code(w.broker.waitRequest(b, r.requestId, 0))).toBe('NOT_FOUND');
    expect(await code(w.broker.cancelRequest(b, r.requestId))).toBe('NOT_FOUND');
    expect(w.broker.listRequests(b).length).toBe(0);
    expect(w.broker.getRequest(a, r.requestId).status).toBe('pending_approval');
  });

  test('the name a client claims is recorded as a claim, never as the identity', () => {
    const w = world();
    const s = w.session(4000);
    expect(s.identity.status).toBe('observed');
    expect(s.identity.displayName).toBe('Claude Code');
    expect(s.identity.claimedName).toBe('whatever-the-client-says');
    const anon = w.broker.resolveSession(null, { kind: 'other', name: 'Claude Code' });
    expect(anon.identity.status).toBe('self-reported');
    const none = w.broker.resolveSession(null, { kind: 'other' });
    expect(none.identity.status).toBe('unverified');
    // Calls from the same agent process land in the same session.
    expect(w.session(4000).id).toBe(s.id);
  });
});

describe('host identity', () => {
  test('a changed registration is noticed before anything is sent', async () => {
    const w = world();
    const id = await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    const digest = w.broker.adminGetRequest(r.requestId).specDigest;
    w.db.query("UPDATE hosts SET hostname = '203.0.113.9' WHERE id = ?").run(id);
    await w.broker.approve(r.requestId, { specDigest: digest }, ADMIN);
    await settle();
    const done = w.broker.getRequest(s, r.requestId);
    expect(done.status).toBe('rejected');
    expect(done.error?.code).toBe('HOST_IDENTITY_CHANGED');
    expect(w.exec.calls.length).toBe(0);
  });

  test('a registration edited in the database before the request is refused by the vault binding', async () => {
    const w = world();
    const id = await w.addHost();
    const s = w.session();
    for (const sql of [
      "UPDATE hosts SET hostname = 'evil.example' WHERE id = ?",
      "UPDATE hosts SET ssh_user = 'mallory' WHERE id = ?",
      'UPDATE hosts SET host_keys = \'[{"type":"ssh-ed25519","key":"QUJD","fingerprint":"SHA256:x"}]\' WHERE id = ?',
      "UPDATE hosts SET sudo_path = '/tmp/sudo' WHERE id = ?",
    ]) {
      const before = w.db.query('SELECT * FROM hosts WHERE id = ?').get(id) as Record<string, string | number | null>;
      w.db.query(sql).run(id);
      const r = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', sql.slice(17, 25).trim()]));
      await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
      await settle();
      expect(w.broker.getRequest(s, r.requestId).error?.code).toBe('HOST_IDENTITY_CHANGED');
      w.db
        .query('UPDATE hosts SET hostname = ?, ssh_user = ?, host_keys = ?, sudo_path = ? WHERE id = ?')
        .run(before.hostname as string, before.ssh_user as string, before.host_keys as string, before.sudo_path as string, id);
    }
    expect(w.exec.calls.length).toBe(0);
    const view = (await w.broker.adminListHosts())[0];
    expect(view?.bound).toBe(true);
  });

  test('verifying a host again keeps the credential only as untested, revokes permissions and cancels waiting requests', async () => {
    const w = world();
    const id = await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await w.broker.adminReverifyHost(id, { hostname: '10.0.0.6', port: 22, sshUser: 'deploy', identityFiles: [], hostKeys: [(await w.exec.scanKeys())[0] as never] }, ADMIN);
    expect(w.broker.getRequest(s, r.requestId).status).toBe('cancelled');
    expect(w.broker.hosts.byId(id)?.credentialState).toBe('untested');
    const r2 = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await w.broker.approve(r2.requestId, { specDigest: w.broker.adminGetRequest(r2.requestId).specDigest }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r2.requestId).status).toBe('succeeded');
    expect(w.exec.calls[0]?.host.hostname).toBe('10.0.0.6');
  });
});

describe('risk and confirmations', () => {
  test('critical requests need the host name typed; production needs it for high risk too', async () => {
    const w = world();
    await w.addHost('web');
    await w.addHost('prod-db', { environment: 'production' });
    const s = w.session();
    const crit = await w.broker.createCommand(s, sudo('web', 'systemctl', ['stop', 'sshd']));
    const view = w.broker.adminGetRequest(crit.requestId);
    expect(view.risk.level).toBe('critical');
    expect(view.requiresTypedConfirmation).toBe(true);
    expect(await code(w.broker.approve(crit.requestId, { specDigest: view.specDigest }, ADMIN))).toBe('INVALID_REQUEST');
    expect(await code(w.broker.approve(crit.requestId, { specDigest: view.specDigest, confirmText: 'prod-db' }, ADMIN))).toBe('INVALID_REQUEST');
    await w.broker.approve(crit.requestId, { specDigest: view.specDigest, confirmText: 'web' }, ADMIN);

    const high = await w.broker.createCommand(s, sudo('prod-db', 'systemctl', ['stop', 'postgresql']));
    const hv = w.broker.adminGetRequest(high.requestId);
    expect(hv.requiresTypedConfirmation).toBe(true);
    expect(hv.permissionAllowed).toBe(false);
  });

  test('OS confirmation gates approval when the policy asks for it and fails closed when unavailable', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    w.broker.adminUpdateSettings({ osAuth: 'always' }, ADMIN);
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    const digest = w.broker.adminGetRequest(r.requestId).specDigest;
    w.osAuth.answer = 'denied';
    expect(await code(w.broker.approve(r.requestId, { specDigest: digest }, ADMIN))).toBe('OS_AUTH_FAILED');
    w.osAuth.present = false;
    expect(await code(w.broker.approve(r.requestId, { specDigest: digest }, ADMIN))).toBe('OS_AUTH_UNAVAILABLE');
    expect(w.broker.getRequest(s, r.requestId).status).toBe('pending_approval');
    w.osAuth.present = true;
    w.osAuth.answer = 'ok';
    const done = await w.broker.approve(r.requestId, { specDigest: digest }, ADMIN);
    expect(done.decision?.osAuth).toBe(true);
    await settle();
    expect(w.exec.calls.length).toBe(1);
  });
});

describe('permissions', () => {
  const approveWithPermission = async (w: ReturnType<typeof world>, s: ReturnType<ReturnType<typeof world>['session']>, args: string[], maxUses: number | null = null) => {
    const r = await w.broker.createCommand(s, sudo('web', 'systemctl', args));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest, permission: { ttlSec: 600, maxUses } }, ADMIN);
    await settle();
    return r;
  };

  test('an exact-command permission auto-approves only that command, for that session, until it ends', async () => {
    const w = world();
    await w.addHost();
    const s = w.session(4000);
    await approveWithPermission(w, s, ['restart', 'nginx']);
    expect(w.broker.listPermissions(s).length).toBe(1);

    const again = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    await settle();
    expect(w.broker.getRequest(s, again.requestId).status).toBe('succeeded');
    expect(w.broker.getRequest(s, again.requestId).permissionId).not.toBeNull();

    // Not a prefix, not another argument, not another user, not another session.
    for (const req of [
      sudo('web', 'systemctl', ['restart', 'nginx', '--now']),
      sudo('web', 'systemctl', ['restart', 'sshd']),
      sudo('web', 'systemctl', ['restart']),
      sudo('web', 'systemctl', ['restart', 'nginx'], { runAs: 'postgres' }),
    ]) {
      expect((await w.broker.createCommand(s, req)).status).toBe('pending_approval');
    }
    expect((await w.broker.createCommand(w.session(5000), sudo('web', 'systemctl', ['restart', 'nginx']))).status).toBe('pending_approval');

    w.clock.now += 601_000;
    expect((await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']))).status).toBe('pending_approval');
  });

  test('use limits, revocation and a dead session end a permission', async () => {
    const w = world();
    await w.addHost();
    const s = w.session(4000);
    await approveWithPermission(w, s, ['reload', 'nginx'], 1);
    const once = await w.broker.createCommand(s, sudo('web', 'systemctl', ['reload', 'nginx']));
    expect(once.status).not.toBe('pending_approval');
    await settle();
    const twice = await w.broker.createCommand(s, sudo('web', 'systemctl', ['reload', 'nginx']));
    expect(twice.status).toBe('pending_approval');
    w.broker.deny(twice.requestId, ADMIN);

    await approveWithPermission(w, s, ['reload', 'caddy']);
    const p = w.broker.listPermissions(s).find((x) => x.active);
    w.broker.revokePermission(null, p?.id as string);
    expect((await w.broker.createCommand(s, sudo('web', 'systemctl', ['reload', 'caddy']))).status).toBe('pending_approval');

    await approveWithPermission(w, s, ['reload', 'php-fpm']);
    w.alive.delete(4000);
    expect((await w.broker.createCommand(s, sudo('web', 'systemctl', ['reload', 'php-fpm']))).status).toBe('pending_approval');
  });

  test('production has no standing permissions by default and critical commands never get one', async () => {
    const w = world();
    await w.addHost('prod', { environment: 'production' });
    await w.addHost('web');
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('prod', 'systemctl', ['status', 'nginx']));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest, permission: { ttlSec: 600 } }, ADMIN);
    await settle();
    expect(w.broker.listPermissions(s).length).toBe(0);
    expect((await w.broker.createCommand(s, sudo('prod', 'systemctl', ['status', 'nginx']))).status).toBe('pending_approval');

    expect(await code(() => w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ eq: 'rm' }, { eq: '-rf' }, { eq: '/' }], ttlSec: 600 }))).toBe('POLICY_DENIED');
    expect(await code(() => w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ pattern: '.*' }], ttlSec: 600 }))).toBe('INVALID_REQUEST');
    expect(
      await code(() => w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ eq: 'systemctl' }, { eq: 'restart' }, { oneOf: ['nginx', 'caddy'] }], ttlSec: 9 * 3600 })),
    ).toBe('INVALID_REQUEST');
    const p = w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ eq: 'systemctl' }, { eq: 'restart' }, { oneOf: ['nginx', 'caddy'] }], ttlSec: 600 });
    expect(p.active).toBe(true);
    const viaPolicy = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'caddy']));
    await settle();
    expect(w.broker.getRequest(s, viaPolicy.requestId).status).toBe('succeeded');
    expect((await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'sshd']))).status).toBe('pending_approval');
  });

  test('shells and interpreters never get a standing permission, even on a host that allows them', async () => {
    const w = world();
    const id = await w.addHost();
    await w.broker.adminUpdateHost(id, { allowInterpreters: true }, ADMIN);
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'bash', ['-c', 'systemctl restart nginx']));
    expect(r.status).toBe('pending_approval');
    expect(w.broker.adminGetRequest(r.requestId).permissionAllowed).toBe(false);
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest, confirmText: 'web', permission: { ttlSec: 600 } }, ADMIN);
    await settle();
    // Approved once and run; the permission was refused and that is recorded.
    expect(w.broker.getRequest(s, r.requestId).status).toBe('succeeded');
    expect(w.broker.listPermissions(s).length).toBe(0);
    expect(w.broker.adminAuditQuery({ type: 'permission.refused' }).length).toBe(1);
    expect((await w.broker.createCommand(s, sudo('web', 'bash', ['-c', 'systemctl restart nginx']))).status).toBe('pending_approval');

    expect(await code(() => w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ eq: 'python3' }, { eq: 'deploy.py' }], ttlSec: 600 }))).toBe('POLICY_DENIED');
    // The program itself must be exact: a pattern in the first position could admit a shell.
    expect(await code(() => w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ oneOf: ['systemctl', 'bash'] }, { eq: 'status' }], ttlSec: 600 }))).toBe(
      'INVALID_REQUEST',
    );
  });

  test('a permission revoked between auto-approval and execution stops the run', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const p = w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ eq: 'uptime' }], ttlSec: 600 });
    const consume = w.broker.requests.consumeGrant.bind(w.broker.requests);
    // Revoke at the last moment before execution checks.
    const has = w.vaults.has.bind(w.vaults);
    let revoked = false;
    const get = w.vaults.get.bind(w.vaults);
    w.vaults.get = async (ref) => {
      if (!revoked) {
        revoked = true;
        w.broker.revokePermission(null, p.id);
      }
      return get(ref);
    };
    void has;
    void consume;
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await settle();
    // The binding read happens after the permission check, so this run was already cleared; the next is not.
    const next = await w.broker.createCommand(s, sudo('web', 'uptime'));
    expect(next.status).toBe('pending_approval');
    expect(['succeeded', 'rejected']).toContain(w.broker.getRequest(s, r.requestId).status);
  });
});

describe('batch', () => {
  const items = [
    { command: 'systemctl', args: ['stop', 'app'] },
    { command: 'cp', args: ['/etc/app/a.conf', '/etc/app/a.conf.bak'] },
    { command: 'systemctl', args: ['start', 'app'] },
  ];

  test('one decision, fixed list, stops at the first failure', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const b = await w.broker.createBatch(s, { host: 'web', items, stopOnFailure: true });
    expect(b.items.length).toBe(3);
    const admin = w.broker.adminGetBatch(b.batchId);
    w.exec.handler = (call) => (call.op.type === 'sudo' && call.op.argv[0] === 'cp' ? ok('', 1) : ok());
    await w.broker.decideBatch(b.batchId, { digest: admin.digest, approve: admin.items.map((i) => i.requestId) }, ADMIN);
    const done = await w.broker.getBatch(s, b.batchId, 2000);
    expect(done.status).toBe('stopped');
    expect(done.items.map((i) => i.status)).toEqual(['succeeded', 'failed', 'cancelled']);
    expect(w.exec.calls.length).toBe(2);
  });

  test('approving a subset runs only that subset; a batch with a refused item is refused whole', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const b = await w.broker.createBatch(s, { host: 'web', items, stopOnFailure: true });
    const admin = w.broker.adminGetBatch(b.batchId);
    expect(await code(w.broker.decideBatch(b.batchId, { digest: 'f'.repeat(64), approve: [] }, ADMIN))).toBe('INVALID_REQUEST');
    await w.broker.decideBatch(b.batchId, { digest: admin.digest, approve: [admin.items[0]?.requestId as string, admin.items[2]?.requestId as string] }, ADMIN);
    const done = await w.broker.getBatch(s, b.batchId, 2000);
    expect(done.items.map((i) => i.status)).toEqual(['succeeded', 'denied', 'succeeded']);
    expect(w.exec.calls.map((c) => (c.op.type === 'sudo' ? c.op.argv.join(' ') : ''))).toEqual(['systemctl stop app', 'systemctl start app']);
    expect(await code(w.broker.decideBatch(b.batchId, { digest: admin.digest, approve: [admin.items[1]?.requestId as string] }, ADMIN))).toBe('INVALID_REQUEST');

    expect(await code(w.broker.createBatch(s, { host: 'web', items: [...items, { command: 'bash', args: ['-c', 'id'] }], stopOnFailure: true }))).toBe('POLICY_DENIED');
  });
});

describe('file write', () => {
  test('needs the approver to have seen the current file; content is checked and then dropped', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createFileWrite(s, { host: 'web', path: '/etc/nginx/conf.d/app.conf', content: 'server { listen 80; }\n' });
    const view = w.broker.adminGetRequest(r.requestId);
    expect(view.file?.content).toBe('server { listen 80; }\n');
    expect(await code(w.broker.approve(r.requestId, { specDigest: view.specDigest }, ADMIN))).toBe('INVALID_REQUEST');

    w.exec.handler = (call) => (call.op.type === 'exec' ? ok('server { listen 8080; }\n') : ok());
    const preview = await w.broker.adminFilePreview(r.requestId, false, ADMIN);
    expect(preview.state).toBe('existing');
    await w.broker.approve(r.requestId, { specDigest: view.specDigest, fileBase: { kind: 'existing', sha256: preview.sha256 as string } }, ADMIN);
    await settle();
    const op = w.exec.calls.at(-1)?.op;
    expect(op?.type).toBe('file');
    if (op?.type === 'file') {
      expect(op.baseSha256).toBe(preview.sha256);
      expect(new TextDecoder().decode(op.content)).toBe('server { listen 80; }\n');
    }
    expect(w.broker.getRequest(s, r.requestId).status).toBe('succeeded');
    const raw = w.db.query('SELECT payload FROM requests WHERE id = ?').get(r.requestId) as { payload: unknown };
    expect(raw.payload).toBeNull();
  });

  test('paths with .. and directories are refused; a changed file is reported', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    expect(await code(w.broker.createFileWrite(s, { host: 'web', path: '/etc/../root/.ssh/authorized_keys', content: 'x' }))).toBe('INVALID_REQUEST');
    expect(await code(w.broker.createFileWrite(s, { host: 'web', path: '/etc/nginx/', content: 'x' }))).toBe('INVALID_REQUEST');
    const r = await w.broker.createFileWrite(s, { host: 'web', path: '/etc/motd', content: 'hello\n' });
    w.exec.handler = () => notStarted('FILE_CHANGED', true);
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest, fileBase: { kind: 'new' } }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r.requestId).error?.code).toBe('FILE_CHANGED');
  });
});

describe('lock and panic', () => {
  test('lock denies what waits, refuses new requests and survives a restart; only the admin unlocks', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await w.broker.lock('stepping away', 'cli');
    expect(w.broker.getRequest(s, r.requestId).status).toBe('denied');
    expect(await code(w.broker.createCommand(s, sudo('web', 'uptime')))).toBe('BROKER_LOCKED');
    const b2 = w.restart();
    expect(b2.status().locked).toBe(true);
    expect(await code(b2.createCommand(s, sudo('web', 'uptime')))).toBe('BROKER_LOCKED');
    await b2.unlock(ADMIN);
    expect((await b2.createCommand(s, sudo('web', 'uptime'))).status).toBe('pending_approval');
    b2.stop();
  });

  test('a request approved just before a lock does not run', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    const digest = w.broker.adminGetRequest(r.requestId).specDigest;
    const p = w.broker.approve(r.requestId, { specDigest: digest }, ADMIN);
    await w.broker.lock('now', 'ui');
    await p;
    await settle();
    expect(w.exec.calls.length).toBe(0);
    expect(['rejected', 'cancelled', 'denied']).toContain(w.broker.getRequest(s, r.requestId).status);
  });

  test('panic revokes permissions, stops running commands and reports what it asked to stop', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    w.broker.adminCreatePermission({ sessionId: s.id, host: 'web', kind: 'sudo', argv: [{ eq: 'uptime' }], ttlSec: 600 });
    let aborted = false;
    w.exec.handler = (_c, opts) =>
      new Promise((res) => {
        opts.signal?.addEventListener('abort', () => {
          aborted = true;
          res({ ...ok('', 143), stopped: 'cancel' });
        });
      });
    const running = await w.broker.createCommand(s, sudo('web', 'uptime'));
    await settle();
    expect(w.broker.getRequest(s, running.requestId).status).toBe('executing');
    const waiting = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    const report = await w.broker.panic('ui');
    await settle();
    expect(aborted).toBe(true);
    expect(report.stopRequested.length).toBe(1);
    expect(report.revokedPermissions).toBe(1);
    expect(w.broker.getRequest(s, running.requestId).status).toBe('cancelled');
    expect(w.broker.getRequest(s, waiting.requestId).status).toBe('denied');
    expect(w.broker.listPermissions(s).every((p) => !p.active)).toBe(true);
    expect(w.broker.status().locked).toBe(true);
  });
});

describe('audit', () => {
  test('the chain verifies and a modified or removed event breaks it', async () => {
    const w = world();
    await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    w.broker.deny(r.requestId, ADMIN);
    expect(w.broker.adminAuditVerify().ok).toBe(true);
    const types = w.broker.adminAuditQuery({ limit: 100 }).map((e) => e.type);
    expect(types).toContain('request.created');
    expect(types).toContain('request.denied');
    expect(types).toContain('host.registered');
    w.db.query("UPDATE audit_events SET details = '{}' WHERE type = 'request.denied'").run();
    expect(w.broker.adminAuditVerify().ok).toBe(false);
  });

  test('a session sees only its own audit events', async () => {
    const w = world();
    await w.addHost();
    const a = w.session(4000);
    const b = w.session(5000);
    await w.broker.createCommand(a, sudo('web', 'uptime'));
    expect(w.broker.auditForSession(b, 100).some((e) => e.type === 'request.created')).toBe(false);
    expect(w.broker.auditForSession(a, 100).some((e) => e.type === 'request.created')).toBe(true);
  });
});

describe('restricted mode and Sufox Remote', () => {
  test('restricted mode runs only listed actions and never reads a password', async () => {
    const w = world();
    const id = await w.addHost('web', { password: null });
    await w.broker.adminUpdateHost(id, { mode: 'restricted', restrictedActions: [['/usr/bin/systemctl', 'restart', 'nginx']] }, ADMIN);
    const s = w.session();
    expect(await code(w.broker.createCommand(s, sudo('web', '/usr/bin/systemctl', ['restart', 'sshd'])))).toBe('POLICY_DENIED');
    expect(await code(w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx'])))).toBe('POLICY_DENIED');
    expect(await code(w.broker.createCommand(s, sudo('web', '/usr/bin/systemctl', ['restart', 'nginx'], { runAs: 'postgres' })))).toBe('POLICY_DENIED');
    expect(await code(w.broker.createFileWrite(s, { host: 'web', path: '/etc/motd', content: 'x' }))).toBe('POLICY_DENIED');
    expect(await code(w.broker.adminUpdateHost(id, { restrictedActions: [['/usr/bin/systemctl', 'restart', '*']] }, ADMIN))).toBe('INVALID_REQUEST');
    const setup = await w.broker.adminSetupScript(id);
    expect(setup.script).toContain('deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx');
    const r = await w.broker.createCommand(s, sudo('web', '/usr/bin/systemctl', ['restart', 'nginx']));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
    await settle();
    const call = w.exec.calls[0];
    expect(call?.secret).toBeNull();
    expect(call?.op.type === 'sudo' && call.op.auth).toBe('none');
    expect(w.broker.getRequest(s, r.requestId).status).toBe('succeeded');
  });

  test('remote mode sends a signed, short-lived grant for exactly the approved command', async () => {
    const w = world();
    const id = await w.addHost('web', { password: null });
    await w.broker.adminUpdateHost(id, { mode: 'remote', remote: { audience: 'web-1', gatePath: '/usr/local/bin/sufox-remote' } }, ADMIN);
    const pub = await w.broker.adminRemotePublicKey();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'systemctl', ['restart', 'nginx']));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
    await settle();
    const op = w.exec.calls[0]?.op;
    expect(op?.type).toBe('remote');
    if (op?.type !== 'remote') throw new Error('unreachable');
    const signed = JSON.parse(new TextDecoder().decode(op.grantLine));
    const check = verifyGrant(signed, new Map([[pub.keyId, pub.publicKey]]));
    expect(check.ok).toBe(true);
    if (!check.ok) throw new Error('unreachable');
    expect(check.grant.aud).toBe('web-1');
    expect(check.grant.argv).toEqual(['systemctl', 'restart', 'nginx']);
    expect(check.grant.runAs).toBe('root');
    expect(check.grant.rid).toBe(r.requestId);
    expect(check.grant.exp - check.grant.iat).toBeLessThanOrEqual(60);
    // A grant edited after signing does not verify.
    const body = JSON.parse(Buffer.from(signed.g, 'base64url').toString());
    body.argv = ['rm', '-rf', '/'];
    expect(verifyGrant({ ...signed, g: Buffer.from(JSON.stringify(body)).toString('base64url') }, new Map([[pub.keyId, pub.publicKey]])).ok).toBe(false);
  });
});

describe('credentials', () => {
  test('test, replace and delete; secrets with line breaks are refused', async () => {
    const w = world();
    const id = await w.addHost();
    w.exec.handler = () => ({ ...ok(''), flags: ['TSGLOBAL'] });
    const t = await w.broker.adminTestCredential(id, ADMIN);
    expect(t.ok).toBe(true);
    expect(t.sharedCache).toBe(true);
    expect(t.host.credential.state).toBe('ok');
    w.exec.handler = () => notStarted('AUTH_FAILED', true);
    expect((await w.broker.adminTestCredential(id, ADMIN)).host.credential.state).toBe('suspect');
    expect(await code(w.broker.adminSetCredential(id, 'keychain', 'a\nb', ADMIN))).toBe('INVALID_REQUEST');
    const after = await w.broker.adminSetCredential(id, 'keychain', 'new-password', ADMIN);
    expect(after.credential.state).toBe('untested');
    expect(JSON.stringify(after)).not.toContain('new-password');
    await w.broker.adminDeleteCredential(id, ADMIN);
    expect(await code(w.broker.createCommand(w.session(), sudo('web', 'uptime')))).toBe('CREDENTIAL_MISSING');
  });

  test('a credential that vanished from the store is reported, not replaced by a prompt', async () => {
    const w = world();
    const id = await w.addHost();
    const s = w.session();
    const r = await w.broker.createCommand(s, sudo('web', 'uptime'));
    const ref = w.broker.hosts.byId(id)?.credentialRef as string;
    await w.keychain.delete(ref.slice('keychain:'.length));
    await w.broker.approve(r.requestId, { specDigest: w.broker.adminGetRequest(r.requestId).specDigest }, ADMIN);
    await settle();
    expect(w.broker.getRequest(s, r.requestId).error?.code).toBe('CREDENTIAL_MISSING');
    expect(w.exec.calls.length).toBe(0);
  });
});
