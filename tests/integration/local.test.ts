/**
 * "This computer" as a host: the local executor, run inside a disposable container as an unprivileged user
 * with a sudo password, so the developer's own sudo is never touched. Checks that the password reaches sudo
 * and nothing else, and that no cached authorisation is left for another process to use.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { DEFAULT_SUDOERS, podmanAvailable, startTarget, type TestTarget } from '../helpers/target.ts';

const REPO = join(import.meta.dir, '..', '..');

interface Result {
  kind: string;
  exitCode?: number;
  stdout?: string;
  stderr?: string;
  passwordSent: boolean;
  stopped?: string;
  flags?: string[];
  error?: { code: string; message: string };
}

describe.skipIf(!podmanAvailable())('this computer as a host (local executor)', () => {
  let t: TestTarget;

  const run = async (op: Record<string, unknown>, password: string | null, extra: { timeoutMs?: number; abortAfterMs?: number } = {}): Promise<Result> => {
    const args = ['podman', 'exec', '-i', '--user', 'deploy', '-w', '/repo', t.name, 'bun', 'tests/fixtures/local/runner.ts', JSON.stringify(op), String(extra.timeoutMs ?? 30_000)];
    if (extra.abortAfterMs) args.push(String(extra.abortAfterMs));
    const proc = Bun.spawn(args, { stdin: new TextEncoder().encode(password ?? ''), stdout: 'pipe', stderr: 'pipe' });
    const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    const line = out.trim().split('\n').at(-1) ?? '';
    try {
      return JSON.parse(line) as Result;
    } catch {
      throw new Error(`runner failed: ${out}\n${err}`);
    }
  };
  const sudo = (argv: string[], runAs = 'root') => ({ type: 'sudo', argv, runAs, auth: 'pw' });
  /** Whether a process of the same user, not started by Sufox, can use sudo without a password now. */
  const othersCanSudo = () => t.exec("su deploy -s /bin/sh -c 'sudo -n true' >/dev/null 2>&1").code === 0;

  beforeAll(async () => {
    t = await startTarget('debian', { mounts: [`${REPO}:/repo:ro`, `${process.execPath}:/usr/local/bin/bun:ro`] });
  }, 240_000);
  afterAll(() => t?.stop());

  test('sudo runs with the password; the command does not see it and nothing else can use sudo afterwards', async () => {
    const r = await run(sudo(['id', '-u']), t.password);
    expect(r).toMatchObject({ kind: 'completed', exitCode: 0, stdout: '0\n', passwordSent: true });
    // A command reading its input gets nothing: the password went to `sudo -v`, not to it.
    const cat = await run(sudo(['cat']), t.password);
    expect(cat).toMatchObject({ kind: 'completed', exitCode: 0, stdout: '' });
    expect(JSON.stringify([r, cat])).not.toContain(t.password);
    expect(othersCanSudo()).toBe(false);
  }, 60_000);

  test('while a command runs, another process of the same user cannot use the authorisation', async () => {
    const running = run(sudo(['sleep', '4']), t.password);
    await Bun.sleep(2500);
    expect(othersCanSudo()).toBe(false);
    expect(await running).toMatchObject({ kind: 'completed', exitCode: 0 });
  }, 60_000);

  test('a wrong or missing password: nothing runs', async () => {
    const wrong = await run(sudo(['touch', '/root/should-not-exist']), t.wrongPassword);
    expect(wrong).toMatchObject({ kind: 'not_started', error: { code: 'AUTH_FAILED' } });
    const none = await run(sudo(['touch', '/root/should-not-exist']), null);
    expect(none).toMatchObject({ kind: 'not_started', error: { code: 'CREDENTIAL_MISSING' }, passwordSent: false });
    expect(t.exec('test -e /root/should-not-exist').code).not.toBe(0);
  }, 60_000);

  test('even where sudo shares its cache between all processes (timestamp_type=global), nothing is left in it', async () => {
    t.sudoers(`Defaults:deploy timestamp_type=global\n${DEFAULT_SUDOERS}`);
    try {
      const running = run(sudo(['sleep', '4']), t.password);
      await Bun.sleep(2500);
      expect(othersCanSudo()).toBe(false);
      expect(await running).toMatchObject({ kind: 'completed', exitCode: 0 });
      expect(othersCanSudo()).toBe(false);
      // An authorisation the user already has in the cache is not used either: the password is asked for.
      const prime = Bun.spawnSync(['podman', 'exec', '-i', '--user', 'deploy', t.name, 'sudo', '-S', '-v', '-p', ''], { stdin: new TextEncoder().encode(`${t.password}\n`) });
      expect(prime.exitCode).toBe(0);
      expect(othersCanSudo()).toBe(true);
      expect((await run(sudo(['id', '-u']), t.wrongPassword)).error?.code).toBe('AUTH_FAILED');
      t.exec("su deploy -s /bin/sh -c 'sudo -K'");
    } finally {
      t.sudoers(DEFAULT_SUDOERS);
    }
  }, 60_000);

  test('NOPASSWD: no password is read; a command the policy does not allow is refused', async () => {
    t.sudoers('deploy ALL=(ALL:ALL) NOPASSWD: /usr/bin/id');
    try {
      expect(await run(sudo(['/usr/bin/id', '-u']), t.password)).toMatchObject({ kind: 'completed', stdout: '0\n', passwordSent: false });
      expect(await run(sudo(['/usr/bin/whoami']), t.password)).toMatchObject({ kind: 'not_started', error: { code: 'SUDO_NOT_PERMITTED' } });
    } finally {
      t.sudoers(DEFAULT_SUDOERS);
    }
  }, 60_000);

  test('a file is written as root through the same checks as on a server', async () => {
    const content = 'hello from sufox\n';
    const sha = createHash('sha256').update(content).digest('hex');
    const r = await run({ type: 'file', path: '/etc/sufox-local-test.conf', content, contentSha256: sha, baseSha256: null, mode: '0644', backup: false, auth: 'pw' }, t.password);
    expect(r).toMatchObject({ kind: 'completed', exitCode: 0 });
    expect(t.exec('cat /etc/sufox-local-test.conf').out).toBe(content);
    expect(t.exec("stat -c '%U %a' /etc/sufox-local-test.conf").out.trim()).toBe('root 644');
    const again = await run({ type: 'file', path: '/etc/sufox-local-test.conf', content, contentSha256: sha, baseSha256: null, mode: '0644', backup: false, auth: 'pw' }, t.password);
    expect(again).toMatchObject({ kind: 'not_started', error: { code: 'FILE_CHANGED' } });
  }, 60_000);

  test('cancel stops the command; a credential test checks the password', async () => {
    const started = Date.now();
    const r = await run(sudo(['sleep', '30']), t.password, { abortAfterMs: 2500 });
    expect(r).toMatchObject({ kind: 'completed', stopped: 'cancel' });
    expect(Date.now() - started).toBeLessThan(20_000);
    expect(t.exec('pgrep -x sleep').code).not.toBe(0);
    const ok = await run({ type: 'credential_test' }, t.password);
    expect(ok).toMatchObject({ kind: 'completed', passwordSent: true, flags: [] });
    expect(othersCanSudo()).toBe(false);
  }, 60_000);

  test('an unprivileged command runs as the user, without sudo', async () => {
    expect(await run({ type: 'exec', argv: ['id', '-un'] }, null)).toMatchObject({ kind: 'completed', exitCode: 0, stdout: 'deploy\n', passwordSent: false });
  }, 60_000);
});
