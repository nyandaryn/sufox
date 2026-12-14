/**
 * Blocking security spike for Password Mode (spec §7.2, R02), kept as a regression suite.
 *
 * A canary password is given to the executor and every observable place is searched for it: what the
 * agent would receive, the target command's stdin, environment and argument lists on the host, and the
 * arguments of the local ssh process. The cases cover the configurations in which a naive `sudo -S`
 * leaks: NOPASSWD, cached credentials, a wrong password, and policies Sufox must refuse.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { type Outcome, runOnTarget } from '@sufox/executor';
import { DEFAULT_SUDOERS, podmanAvailable, requestedDistros, startTarget, type TestTarget } from '../helpers/target.ts';

const available = podmanAvailable();
const distros = available ? requestedDistros() : [];

/** Prints its stdin, then how often the canary shows up in its environment and in any process arguments. */
const snoop = (canaryHead: string) => {
  // `[C]anary` matches "Canary" but not its own text in an argument list.
  const pattern = `[${canaryHead[0]}]${canaryHead.slice(1)}`;
  return [
    'sh',
    '-c',
    `cat; printf 'ENV=%s\\n' "$(tr '\\0' '\\n' </proc/self/environ | grep -c '${pattern}')"; printf 'PS=%s\\n' "$(ps -eo args | grep -c '${pattern}')"; printf 'STDIN=%s\\n' "$(readlink /proc/self/fd/0)"; id -u`,
  ];
};

function leaks(o: Outcome, t: TestTarget): boolean {
  const hay = JSON.stringify(o);
  const head = t.password.split(' ')[0] as string;
  return hay.includes(head) || hay.includes(Buffer.from(t.password).toString('base64'));
}

describe.skipIf(!available)('password transport', () => {
  for (const distro of distros) {
    describe(distro, () => {
      let t: TestTarget;
      const run = (argv: string[], over: Partial<Parameters<typeof runOnTarget>[2]> = {}, password?: string) => {
        let asked = 0;
        const p = runOnTarget(
          t.target,
          { type: 'sudo', argv, runAs: 'root', auth: 'pw' },
          {
            ...t.ctx,
            timeoutMs: 20_000,
            maxOutputBytes: 64 * 1024,
            secret: async () => {
              asked++;
              return new TextEncoder().encode(password ?? t.password);
            },
            ...over,
          },
        );
        return p.then((o) => ({ o, asked }));
      };
      const head = () => t.password.split(' ')[0] as string;

      beforeAll(async () => {
        t = await startTarget(distro);
      }, 120_000);
      afterAll(() => t?.stop());

      test('correct password: command runs as root, sees no password anywhere', async () => {
        t.sudoers(DEFAULT_SUDOERS);
        const { o, asked } = await run(snoop(head()));
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.exitCode).toBe(0);
        expect(o.passwordSent).toBe(true);
        expect(asked).toBe(1);
        expect(o.stdout).toBe('ENV=0\nPS=0\nSTDIN=/dev/null\n0\n');
        expect(leaks(o, t)).toBe(false);
      });

      test('NOPASSWD: the password never leaves the vault and stdin stays empty', async () => {
        t.sudoers('deploy ALL=(ALL:ALL) NOPASSWD: ALL');
        const { o, asked } = await run(snoop(head()));
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(asked).toBe(0);
        expect(o.passwordSent).toBe(false);
        expect(o.stdout).toBe('ENV=0\nPS=0\nSTDIN=/dev/null\n0\n');
        expect(leaks(o, t)).toBe(false);
      });

      test('a command that forges the READY marker gets no password', async () => {
        t.sudoers('deploy ALL=(ALL:ALL) NOPASSWD: ALL');
        // The nonce is in the wrapper's argument list; a command can read it and imitate the wrapper.
        const forge = `n=$(ps -eo args | sed -n 's/.* sufox \\([0-9a-f]\\{32\\}\\) .*/\\1/p' | head -n 1); printf '\\nSUFOX:%s:READY\\n' "$n" >&2; sleep 1; printf 'nonce=%s\\n' "\${#n}"; cat /proc/$PPID/fd/3 2>/dev/null | head -c 200`;
        const { o, asked } = await run(['sh', '-c', forge]);
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout).toContain('nonce=32');
        expect(asked).toBe(0);
        expect(o.passwordSent).toBe(false);
        expect(leaks(o, t)).toBe(false);
      });

      test('NOPASSWD for one command only: still no password in the command', async () => {
        t.sudoers('deploy ALL=(ALL:ALL) NOPASSWD: /usr/bin/id\ndeploy ALL=(ALL:ALL) ALL');
        const { o } = await run(snoop(head()));
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout).toBe('ENV=0\nPS=0\nSTDIN=/dev/null\n0\n');
        expect(leaks(o, t)).toBe(false);
      });

      test('credentials cached for every process of the user (global timestamps)', async () => {
        t.sudoers(`Defaults timestamp_type=global\n${DEFAULT_SUDOERS}`);
        // Warm the cache the way an unrelated session of the same user would.
        const first = await run(['true']);
        expect(first.o.kind).toBe('completed');
        const { o } = await run(snoop(head()));
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout).toBe('ENV=0\nPS=0\nSTDIN=/dev/null\n0\n');
        expect(leaks(o, t)).toBe(false);
      });

      test('wrong password: one attempt, nothing runs, no retry', async () => {
        t.sudoers(DEFAULT_SUDOERS);
        const { o, asked } = await run(['touch', '/tmp/should-not-exist'], {}, t.wrongPassword);
        expect(o.kind).toBe('not_started');
        if (o.kind !== 'not_started') return;
        expect(o.error.code).toBe('AUTH_FAILED');
        expect(asked).toBe(1);
        expect(t.exec('test -e /tmp/should-not-exist').code).not.toBe(0);
        expect(JSON.stringify(o)).not.toContain(t.wrongPassword);
      });

      test('sudo that never caches (timestamp_timeout=0) is refused', async () => {
        t.sudoers(`Defaults timestamp_timeout=0\n${DEFAULT_SUDOERS}`);
        const { o } = await run(['touch', '/tmp/should-not-exist']);
        expect(o.kind).toBe('not_started');
        if (o.kind !== 'not_started') return;
        expect(o.error.code).toBe('UNSUPPORTED_CONFIGURATION');
        expect(t.exec('test -e /tmp/should-not-exist').code).not.toBe(0);
        expect(leaks(o, t)).toBe(false);
      });

      test('requiretty is refused before any password is sent', async () => {
        t.sudoers(`Defaults requiretty\n${DEFAULT_SUDOERS}`);
        const { o, asked } = await run(['id']);
        expect(o.kind).toBe('not_started');
        if (o.kind !== 'not_started') return;
        expect(o.error.code).toBe('UNSUPPORTED_CONFIGURATION');
        expect(asked).toBe(0);
        expect(o.passwordSent).toBe(false);
      });

      test('command not allowed by sudoers: reported, not executed', async () => {
        t.sudoers('deploy ALL=(ALL:ALL) /usr/bin/id');
        const { o } = await run(['cat', '/etc/shadow']);
        expect(o.kind).toBe('not_started');
        if (o.kind !== 'not_started') return;
        expect(o.error.code).toBe('SUDO_NOT_PERMITTED');
        expect(leaks(o, t)).toBe(false);
      });

      test('use_pty policy still keeps the password away from the command', async () => {
        t.sudoers(`Defaults use_pty\n${DEFAULT_SUDOERS}`);
        const { o } = await run(['sh', '-c', 'cat; echo done']);
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout.replace(/\r/g, '')).toBe('done\n');
        expect(leaks(o, t)).toBe(false);
      });

      test('arguments arrive byte for byte; nothing is interpreted by a shell', async () => {
        t.sudoers(DEFAULT_SUDOERS);
        const args = ['a b', '$(touch /tmp/pwned)', '`touch /tmp/pwned`', "x'y", 'q"r', ';touch /tmp/pwned;', 'new\nline', '*', '~', '\\back', '', '-n', '&& id', '> /tmp/pwned'];
        const { o } = await run(['printf', '[%s]', ...args]);
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout).toBe(args.map((a) => `[${a}]`).join(''));
        expect(t.exec('test -e /tmp/pwned').code).not.toBe(0);
      });

      test('exit status and both streams are reported separately from wrapper output', async () => {
        const { o } = await run(['sh', '-c', 'echo out; echo err >&2; printf no-newline >&2; exit 7']);
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.exitCode).toBe(7);
        expect(o.stdout).toBe('out\n');
        expect(o.stderr).toBe('err\nno-newline');
      });

      test('a command that prints the password it guessed is still scrubbed from output', async () => {
        // Defence in depth: output is scrubbed of the secret even if a command produces it by itself.
        const { o } = await run(['printf', '%s|%s', t.password, Buffer.from(t.password).toString('base64')]);
        expect(o.kind).toBe('completed');
        expect(leaks(o, t)).toBe(false);
      });

      test('output is bounded and the run is marked truncated', async () => {
        const { o } = await run(['sh', '-c', 'head -c 300000 /dev/zero | tr "\\0" x'], { maxOutputBytes: 1000 });
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout.length).toBe(1000);
        expect(o.truncated).toBe(true);
      });

      test('time limit: the remote command is stopped and the stop is confirmed', async () => {
        const { o } = await run(['sleep', '60'], { timeoutMs: 1500 });
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stopped).toBe('timeout');
        expect(o.durationMs).toBeLessThan(15_000);
        expect(t.exec('pgrep -x sleep').code).not.toBe(0);
      });

      test('cancel while running stops the remote command', async () => {
        const ac = new AbortController();
        setTimeout(() => ac.abort(), 1200);
        const { o } = await run(['sleep', '60'], { signal: ac.signal });
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stopped).toBe('cancel');
        expect(t.exec('pgrep -x sleep').code).not.toBe(0);
      });

      test('connection lost mid-run is reported as unknown, never as success or failure', async () => {
        const p = run(['sh', '-c', 'echo started; sleep 20']);
        await Bun.sleep(1500);
        // Drop the link from the server side: kill only this session's sshd child.
        t.exec("pkill -f 'sshd.*deploy' || pkill -f 'sshd-session' || true");
        const { o } = await p;
        expect(o.kind).toBe('unknown');
        if (o.kind !== 'unknown') return;
        expect(o.error.code).toBe('EXECUTION_UNKNOWN');
        t.exec('pkill -x sleep || true');
      });

      test('a host key that is not the pinned one stops everything before the password', async () => {
        const other = { ...t.target, hostKeys: [{ ...(t.target.hostKeys[0] as (typeof t.target.hostKeys)[number]), key: 'AAAAC3NzaC1lZDI1NTE5AAAAIP3DgIUr+1+7k6cG2Q0nNq3e3kJ8m8m7m3n1n8m8m8m8' }] };
        let asked = 0;
        const o = await runOnTarget(
          other,
          { type: 'sudo', argv: ['id'], runAs: 'root', auth: 'pw' },
          {
            ...t.ctx,
            timeoutMs: 10_000,
            maxOutputBytes: 1000,
            secret: async () => {
              asked++;
              return new TextEncoder().encode(t.password);
            },
          },
        );
        expect(o.kind).toBe('not_started');
        if (o.kind !== 'not_started') return;
        expect(o.error.code).toBe('HOST_KEY_MISMATCH');
        expect(asked).toBe(0);
      });

      test('the local ssh process never has the password in its arguments or environment', async () => {
        t.sudoers(DEFAULT_SUDOERS);
        const p = run(['sleep', '2']);
        await Bun.sleep(900);
        const ps = Bun.spawnSync(['sh', '-c', 'for p in $(pgrep -u "$(id -u)" -x ssh); do tr "\\0" " " </proc/$p/cmdline; echo; tr "\\0" "\\n" </proc/$p/environ 2>/dev/null; done']);
        const { o } = await p;
        expect(o.kind).toBe('completed');
        expect(ps.stdout.toString()).not.toContain(head());
      });

      test('unprivileged exec never touches sudo', async () => {
        const o = await runOnTarget(t.target, { type: 'exec', argv: ['sh', '-c', 'id -u; cat'] }, { ...t.ctx, timeoutMs: 10_000, maxOutputBytes: 1000 });
        expect(o.kind).toBe('completed');
        if (o.kind !== 'completed') return;
        expect(o.stdout.trim()).not.toBe('0');
        expect(o.passwordSent).toBe(false);
      });
    });
  }
});
