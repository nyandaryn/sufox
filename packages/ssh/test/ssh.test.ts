import { describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classifyEffective, discoverAliases, fingerprint, identityFingerprint, isConcreteAlias, parseKeyLines, parseSshG, shJoin, shQuote, splitConfigLine } from '../src/index.ts';

describe('quoting of the remote command', () => {
  test('every argument is single-quoted; a quote inside is closed, escaped, reopened', () => {
    expect(shQuote('plain')).toBe("'plain'");
    expect(shQuote('')).toBe("''");
    expect(shQuote("it's")).toBe("'it'\\''s'");
    expect(shJoin(['echo', '$HOME', 'a b', '', '`id`', '$(id)'])).toBe("'echo' '$HOME' 'a b' '' '`id`' '$(id)'");
  });

  test('a local POSIX shell returns the arguments byte for byte', async () => {
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a literal the shell must not expand
    const args = ['a b', "it's", '$HOME ${PATH} $(id) `id`', 'back\\slash \\n', '*', '~', ';|&<>', 'new\nline', '\ttab', '--', '-n', 'ünï©ödé', '"dq"', '!', '#x', ''];
    const proc = Bun.spawn(['sh', '-c', `printf '%s\\0' ${shJoin(args)}`], { stdout: 'pipe', stderr: 'pipe' });
    const out = await new Response(proc.stdout).text();
    expect(await proc.exited).toBe(0);
    expect(out.split('\0').slice(0, -1)).toEqual(args);
  });
});

describe('reading ssh configuration as text', () => {
  test('lines', () => {
    expect(splitConfigLine('  Host web-1 "my host" # c')).toEqual({ keyword: 'host', args: ['web-1', 'my host'] });
    expect(splitConfigLine('HostName=example.com')).toEqual({ keyword: 'hostname', args: ['example.com'] });
    expect(splitConfigLine('IdentityFile "~/my keys/id"')).toEqual({ keyword: 'identityfile', args: ['~/my keys/id'] });
    expect(splitConfigLine('# comment')).toBeNull();
    expect(splitConfigLine('   ')).toBeNull();
  });

  test('only concrete names are aliases', () => {
    expect(['web-1', 'a.b', '*', 'web-?', '!bad', ''].map(isConcreteAlias)).toEqual([true, true, false, false, false, false]);
  });

  test('discovery follows includes, reports settings that run local programs, runs nothing', () => {
    const home = mkdtempSync(join(tmpdir(), 'sufox-ssh-'));
    try {
      mkdirSync(join(home, '.ssh', 'config.d'), { recursive: true });
      const marker = join(home, 'ran');
      writeFileSync(
        join(home, '.ssh', 'config'),
        [
          'Include config.d/*',
          'Host web-1 web-2 *.internal !skip',
          '  HostName 10.0.0.1',
          `  ProxyCommand touch ${marker}`,
          `Match exec "touch ${marker}"`,
          '  User x',
          'Host web-1',
          '  Port 2222',
          `  LocalCommand touch ${marker}`,
          `  KnownHostsCommand touch ${marker}`,
          'Include ~/.ssh/config',
        ].join('\n'),
      );
      writeFileSync(join(home, '.ssh', 'config.d', 'db'), 'Host db-1\n  HostName 10.0.0.2\n  ProxyCommand none\n');
      const d = discoverAliases({ home });
      expect(d.aliases.map((a) => a.alias).sort()).toEqual(['db-1', 'web-1', 'web-2']);
      expect(d.patterns.sort()).toEqual(['!skip', '*.internal']);
      expect(d.notes.map((n) => n.kind).sort()).toEqual(['known-hosts-command', 'local-command', 'match-exec', 'proxy-command']);
      expect(d.files.length).toBe(2);
      expect(existsSync(marker)).toBe(false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test('a missing configuration is an empty result', () => {
    const d = discoverAliases({ home: '/nonexistent-sufox-home' });
    expect(d).toEqual({ aliases: [], patterns: [], notes: [], files: [] });
  });
});

describe('effective configuration from `ssh -G`', () => {
  const parse = (lines: string[]) => classifyEffective('web', parseSshG(`${lines.join('\n')}\n`), { home: '/nonexistent-sufox-home' });
  const base = ['hostname 10.0.0.1', 'port 2222', 'user deploy'];

  test('plain host is supported and carried over', () => {
    const e = parse(base);
    expect(e).toMatchObject({ hostname: '10.0.0.1', port: 2222, user: 'deploy', supported: true });
  });

  test('settings that would run a program or route through another host reject the host', () => {
    for (const line of ['proxyjump bastion', 'proxycommand nc %h %p', 'remotecommand tmux']) {
      const e = parse([...base, line]);
      expect([line, e.supported]).toEqual([line, false]);
      expect(e.features.some((f) => f.class === 'unsupported')).toBe(true);
    }
  });

  test('settings Sufox overrides are reported as ignored, not silently dropped', () => {
    const e = parse([...base, 'forwardagent yes', 'controlmaster auto', 'stricthostkeychecking no']);
    expect(e.supported).toBe(true);
    const ignored = e.features.filter((f) => f.class === 'ignored').map((f) => f.option);
    expect(ignored).toContain('ForwardAgent');
    expect(ignored).toContain('StrictHostKeyChecking');
  });
});

describe('host keys', () => {
  const key = 'AAAAC3NzaC1lZDI1NTE5AAAAIBih2zk7Ryp8x6gJCv9anSBaBajg0J/mJ/ur0FZT0hNC';

  test('fingerprints are the OpenSSH SHA256 form', () => {
    const expected = `SHA256:${createHash('sha256').update(Buffer.from(key, 'base64')).digest('base64').replace(/=+$/, '')}`;
    expect(fingerprint(key)).toBe(expected);
  });

  test('key lines are parsed, de-duplicated, and junk is ignored', () => {
    const text = [
      `# 10.0.0.1:22 SSH-2.0-OpenSSH_10.2`,
      `[10.0.0.1]:2222 ssh-ed25519 ${key}`,
      `[10.0.0.1]:2222 ssh-ed25519 ${key}`,
      'garbage line',
      '',
      `10.0.0.1 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7`,
    ].join('\n');
    const keys = parseKeyLines(text);
    expect(keys.map((k) => k.type)).toEqual(['ssh-ed25519', 'ssh-rsa']);
    expect(keys[0]?.fingerprint).toBe(fingerprint(key));
  });

  test('the identity of a host does not depend on key order and changes with any key', () => {
    const a = { type: 'ssh-ed25519', key, fingerprint: fingerprint(key) };
    const b = { type: 'ssh-rsa', key: 'AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7', fingerprint: fingerprint('AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7') };
    expect(identityFingerprint([a, b])).toBe(identityFingerprint([b, a]));
    expect(identityFingerprint([a])).not.toBe(identityFingerprint([a, b]));
  });
});
