import { describe, expect, test } from 'bun:test';
import { checkCommand, checkConstraints, checkRunAs, compilePattern, matchesConstraints, RateLimiter } from '../src/policy.ts';
import { assessRisk, needsTypedConfirmation, shellEscape } from '../src/risk.ts';

const code = (fn: () => unknown): string | null => {
  try {
    fn();
    return null;
  } catch (e) {
    return (e as { code?: string }).code ?? 'THROWN';
  }
};
const cmd = (argv: string[], over: Partial<Parameters<typeof checkCommand>[0]> = {}) => code(() => checkCommand({ argv, allowInterpreters: false, allowedActions: null, ...over }));

describe('command checks before anyone is asked', () => {
  test('one program, not a command line', () => {
    expect(cmd(['systemctl', 'restart', 'nginx'])).toBeNull();
    expect(cmd(['/usr/sbin/nginx', '-t'])).toBeNull();
    expect(cmd([''])).toBe('INVALID_REQUEST');
    expect(cmd(['systemctl restart nginx'])).toBe('INVALID_REQUEST');
    expect(cmd(['-rf'])).toBe('INVALID_REQUEST');
    expect(cmd(['FOO=1', 'id'])).toBe('INVALID_REQUEST');
    expect(cmd(['bin/tool'])).toBe('INVALID_REQUEST');
    expect(cmd(['/usr/../bin/sh'])).toBe('INVALID_REQUEST');
    expect(cmd(['echo', 'a\0b'])).toBe('INVALID_REQUEST');
    expect(cmd(['echo', 'x'.repeat(200_000)])).toBe('INVALID_REQUEST');
  });

  test('anything that runs other programs is refused unless the host allows it', () => {
    for (const argv of [
      ['bash', '-c', 'id'],
      ['/bin/sh'],
      ['python3', '-c', 'print(1)'],
      ['env', 'X=1', 'id'],
      ['sudo', 'id'],
      ['su', '-'],
      ['find', '/', '-exec', 'sh', '{}', ';'],
      ['tar', '--to-command=sh', '-xf', 'a'],
      ['xargs', 'rm'],
      ['vim', '/etc/hosts'],
      ['docker', 'exec', 'c', 'id'],
      ['systemctl', 'edit', 'nginx'],
    ]) {
      expect([argv.join(' '), cmd(argv)]).toEqual([argv.join(' '), 'POLICY_DENIED']);
      expect(shellEscape(argv)).not.toBeNull();
    }
    expect(cmd(['bash', '-c', 'id'], { allowInterpreters: true })).toBeNull();
    for (const argv of [
      ['systemctl', 'restart', 'nginx'],
      ['find', '/var/log', '-name', '*.gz'],
      ['tar', '-xf', 'a.tar'],
      ['docker', 'ps'],
      ['cat', '/etc/hosts'],
    ]) {
      expect([argv.join(' '), shellEscape(argv)]).toEqual([argv.join(' '), null]);
    }
  });

  test('Restricted Access Mode allows exactly the listed command lines', () => {
    const allowedActions = [['/usr/bin/systemctl', 'reload', 'nginx']];
    expect(cmd(['/usr/bin/systemctl', 'reload', 'nginx'], { allowedActions })).toBeNull();
    expect(cmd(['/usr/bin/systemctl', 'reload', 'nginx', '--now'], { allowedActions })).toBe('POLICY_DENIED');
    expect(cmd(['/usr/bin/systemctl', 'reload'], { allowedActions })).toBe('POLICY_DENIED');
    expect(cmd(['systemctl', 'reload', 'nginx'], { allowedActions })).toBe('POLICY_DENIED');
    expect(cmd(['/usr/bin/systemctl', 'stop', 'nginx'], { allowedActions, allowInterpreters: true })).toBe('POLICY_DENIED');
  });

  test('target user names', () => {
    for (const ok of ['root', 'www-data', 'postgres', '_apt', 'svc$']) expect(code(() => checkRunAs(ok))).toBeNull();
    for (const bad of ['', '-u', 'a b', 'root;id', '#0', 'x'.repeat(65), 'a/b']) expect([bad, code(() => checkRunAs(bad))]).toEqual([bad, 'INVALID_REQUEST']);
  });
});

describe('standing permission constraints', () => {
  test('exact length, position by position, never a prefix', () => {
    const c = [{ eq: 'systemctl' }, { oneOf: ['restart', 'reload'] }, { pattern: 'nginx|caddy' }];
    expect(matchesConstraints(c, ['systemctl', 'restart', 'nginx'])).toBe(true);
    expect(matchesConstraints(c, ['systemctl', 'reload', 'caddy'])).toBe(true);
    expect(matchesConstraints(c, ['systemctl', 'stop', 'nginx'])).toBe(false);
    expect(matchesConstraints(c, ['systemctl', 'restart', 'nginx', '--now'])).toBe(false);
    expect(matchesConstraints(c, ['systemctl', 'restart'])).toBe(false);
    // a pattern must match the whole argument
    expect(matchesConstraints(c, ['systemctl', 'restart', 'nginx.service; id'])).toBe(false);
    expect(matchesConstraints(c, ['systemctl', 'restart', 'xnginx'])).toBe(false);
    expect(matchesConstraints([{ eq: 'a' }, {}], ['a', 'b'])).toBe(false);
  });

  test('the program is always exact; shapes are validated', () => {
    expect(code(() => checkConstraints([{ eq: 'systemctl' }, { pattern: '[a-z0-9-]+\\.service' }]))).toBeNull();
    expect(code(() => checkConstraints([{ pattern: 'system.*' }]))).toBe('INVALID_REQUEST');
    expect(code(() => checkConstraints([{ oneOf: ['a', 'b'] }]))).toBe('INVALID_REQUEST');
    expect(code(() => checkConstraints([]))).toBe('INVALID_REQUEST');
    expect(code(() => checkConstraints([{ eq: 'a' }, { eq: 'b', pattern: 'c' }]))).toBe('INVALID_REQUEST');
    expect(code(() => checkConstraints([{ eq: 'a' }, { oneOf: [] }]))).toBe('INVALID_REQUEST');
  });

  test('patterns that match everything or can run for ever are refused', () => {
    for (const bad of ['.*', '.+', '(.*)', '(a+)+', '(a*)*', '((a+))+', '(a|a)*', '(a|ab){2,}', 'a**', 'a+*', 'a{2,}+', 'a+b+c+', 'a{1,99}b*c*', 'a{x}', '(?=x)', '\\1', '', 'x'.repeat(129), '(']) {
      expect([bad, code(() => compilePattern(bad))]).toEqual([bad, 'INVALID_REQUEST']);
    }
    for (const ok of ['nginx|caddy', '[a-z0-9-]+\\.service', '(nginx|caddy)(\\.service)?', '/var/www/[a-z0-9-]+/[a-z0-9.-]+', '[0-9]{1,5}', 'a+?', '[*+]x']) {
      expect([ok, code(() => compilePattern(ok))]).toEqual([ok, null]);
    }
    expect(compilePattern('[a-z0-9-]+\\.service').test('nginx.service')).toBe(true);
    expect(compilePattern('[a-z0-9-]+\\.service').test('nginx.service\n')).toBe(false);

    // the worst pattern that is still accepted stays fast on the longest input a pattern is tried on
    const worst = [{ eq: 'x' }, { pattern: '[a-z]*[a-z]*!' }];
    const started = performance.now();
    expect(matchesConstraints(worst, ['x', 'a'.repeat(256)])).toBe(false);
    expect(performance.now() - started).toBeLessThan(500);
    expect(matchesConstraints([{ eq: 'x' }, { pattern: '[a-z]+' }], ['x', 'a'.repeat(257)])).toBe(false);
  });

  test('rate limiter is a sliding window per key', () => {
    const rl = new RateLimiter(2, 1000);
    expect([rl.take('a', 0), rl.take('a', 10), rl.take('a', 20)]).toEqual([true, true, false]);
    expect(rl.take('b', 20)).toBe(true);
    expect(rl.take('a', 1001)).toBe(true);
  });
});

describe('risk shown to the approver', () => {
  const risk = (argv: string[], kind: 'sudo' | 'exec' = 'sudo', runAs = 'root') => assessRisk({ kind, argv, runAs, environment: 'staging' } as never);
  const level = (argv: string[]) => risk(argv).level;

  test('levels', () => {
    expect(level(['rm', '-rf', '/'])).toBe('critical');
    expect(level(['dd', 'if=/dev/zero', 'of=/dev/sda'])).toBe('critical');
    expect(level(['bash', '-c', 'id'])).toBe('critical');
    expect(level(['cat', '/etc/shadow'])).toBe('high');
    expect(level(['systemctl', 'restart', 'nginx'])).toBe('medium');
    // an unknown program is never "low": the approver is told Sufox has no rule for it
    const unknown = risk(['frobnicate', '--all']);
    expect(unknown.level).toBe('medium');
    expect(unknown.reasons.join(' ')).toContain('no rule');
  });

  test('typed confirmation: critical everywhere, high on production', () => {
    expect(needsTypedConfirmation(risk(['rm', '-rf', '/']), 'staging')).toBe(true);
    expect(needsTypedConfirmation(risk(['cat', '/etc/shadow']), 'staging')).toBe(false);
    expect(needsTypedConfirmation(risk(['cat', '/etc/shadow']), 'production')).toBe(true);
    expect(needsTypedConfirmation(risk(['systemctl', 'restart', 'nginx']), 'production')).toBe(false);
  });

  test('a shell stays critical even without sudo', () => {
    expect(risk(['bash', '-c', 'id'], 'exec').level).toBe('critical');
    expect(risk(['rm', '-rf', '/'], 'exec').level).toBe('high');
  });
});
