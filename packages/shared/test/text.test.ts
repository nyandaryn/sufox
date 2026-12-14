import { describe, expect, test } from 'bun:test';
import {
  batchDigest,
  canonicalJson,
  displayArg,
  displayCommand,
  generateSigningKey,
  plainText,
  REDACTED,
  redactArgv,
  redactText,
  scrubSecret,
  signGrant,
  specDigest,
  verifyGrant,
  visible,
} from '../src/index.ts';

describe('what the approver sees', () => {
  test('invisible and direction-changing characters are spelled out', () => {
    expect(visible('a‮b​c')).toBe('a\\u{202e}b\\u{200b}c');
    expect(visible('x\ty\nz\x1b[31m')).toBe('x\\ty\\nz\\e[31m');
    expect(visible('plain text 123')).toBe('plain text 123');
  });

  test('arguments are quoted so that their boundaries cannot be misread', () => {
    expect(displayArg('plain')).toBe('plain');
    expect(displayArg('')).toBe("''");
    expect(displayArg('a b')).toBe("'a b'");
    expect(displayCommand(['rm', '-rf', '/var/www/my site', ''])).toBe("rm -rf '/var/www/my site' ''");
    // one argument that looks like two commands stays one visible unit
    expect(displayCommand(['echo', 'a; rm -rf /'])).toBe("echo 'a; rm -rf /'");
  });

  test('free text from an agent is flattened to one bounded line', () => {
    expect(plainText('line1\nline2\x07 ‮x', 50)).toBe('line1\\nline2\\x07 \\u{202e}x');
    expect(plainText('x'.repeat(600)).length).toBeLessThanOrEqual(501);
  });
});

describe('redaction of what is kept after a request', () => {
  const r = (argv: string[]) => redactArgv(argv).argv;

  test('flags, environment assignments, URLs, headers, known token shapes', () => {
    expect(r(['tool', '--password=hunter2'])).toEqual(['tool', `--password=${REDACTED}`]);
    expect(r(['tool', '--token', 'abc', 'next'])).toEqual(['tool', '--token', REDACTED, 'next']);
    expect(r(['env', 'DB_PASSWORD=x1', 'PATH=/bin'])).toEqual(['env', `DB_PASSWORD=${REDACTED}`, 'PATH=/bin']);
    expect(r(['git', 'clone', 'https://user:pw@host/x'])).toEqual(['git', 'clone', `https://user:${REDACTED}@host/x`]);
    expect(r(['x', 'Authorization: Bearer xyz'])).toEqual(['x', `Authorization: Bearer ${REDACTED}`]);
    expect(r(['x', `ghp_${'a'.repeat(36)}`])).toEqual(['x', REDACTED]);
  });

  test('programs with their own password options', () => {
    expect(r(['mysql', '-uroot', '-psecret123', 'db'])).toEqual(['mysql', '-uroot', `-p${REDACTED}`, 'db']);
    expect(r(['/usr/bin/mysqldump', '-psecret123'])).toEqual(['/usr/bin/mysqldump', `-p${REDACTED}`]);
    expect(r(['redis-cli', '-a', 'secret', 'ping'])).toEqual(['redis-cli', '-a', REDACTED, 'ping']);
    expect(r(['sshpass', '-p', 'secret', 'ssh', 'h'])).toEqual(['sshpass', '-p', REDACTED, 'ssh', 'h']);
    expect(r(['curl', '-u', 'admin:secret', 'https://h/'])).toEqual(['curl', '-u', `admin:${REDACTED}`, 'https://h/']);
    expect(r(['curl', '-H', 'Authorization: Bearer abc', '-H', 'Accept: text/plain', '-H', 'X-Api-Key: k'])).toEqual([
      'curl',
      '-H',
      `Authorization: Bearer ${REDACTED}`,
      '-H',
      'Accept: text/plain',
      '-H',
      `X-Api-Key: ${REDACTED}`,
    ]);
  });

  test('ordinary arguments are untouched', () => {
    const argv = ['ssh', '-p2222', 'host', 'systemctl', 'restart', 'nginx', '-p', '80'];
    expect(redactArgv(argv)).toEqual({ argv, redacted: false });
    // `-p` is a password only for the programs that define it so
    expect(r(['tar', '-pxf', 'a.tar'])).toEqual(['tar', '-pxf', 'a.tar']);
  });

  test('reasons lose obvious secrets', () => {
    expect(redactText('rotate, password=hunter2 then token: abcdef')).toBe(`rotate, password=${REDACTED} then token: ${REDACTED}`);
    expect(redactText('restart nginx to pick up the config')).toBe('restart nginx to pick up the config');
  });

  test('a known secret is removed from output in plain, base64, hex and URL forms', () => {
    const pw = 'Tr0ub4dor&3 x';
    const text = [pw, Buffer.from(pw).toString('base64'), Buffer.from(pw).toString('hex'), encodeURIComponent(pw)].join(' | ');
    const out = scrubSecret(text, pw);
    expect(out).toBe([REDACTED, REDACTED, REDACTED, REDACTED].join(' | '));
    expect(scrubSecret('abc', 'abc')).toBe('abc'); // too short to scrub without wrecking output
  });
});

describe('digests', () => {
  test('canonical JSON does not depend on key order', () => {
    expect(canonicalJson({ b: 1, a: [2, { d: 1, c: 2 }] })).toBe('{"a":[2,{"c":2,"d":1}],"b":1}');
    expect(canonicalJson({ a: 1, b: 2 })).toBe(canonicalJson({ b: 2, a: 1 }));
  });

  test('any change to what would run changes the digest', () => {
    const base = { kind: 'sudo', hostId: 'h1', argv: ['systemctl', 'restart', 'nginx'], runAs: 'root', timeoutMs: 1000, maxOutputBytes: 1000 } as never as Parameters<typeof specDigest>[0];
    const d = specDigest(base);
    expect(specDigest({ ...base })).toBe(d);
    expect(specDigest({ ...base, argv: ['systemctl', 'restart', 'nginx '] })).not.toBe(d);
    expect(specDigest({ ...base, argv: ['systemctl', 'restart nginx'] })).not.toBe(d);
    expect(specDigest({ ...base, runAs: 'postgres' })).not.toBe(d);
    expect(specDigest({ ...base, hostId: 'h2' })).not.toBe(d);
    expect(batchDigest(['a', 'b'], true)).not.toBe(batchDigest(['b', 'a'], true));
    expect(batchDigest(['a', 'b'], true)).not.toBe(batchDigest(['a', 'b'], false));
  });
});

describe('signed grants', () => {
  const key = generateSigningKey();
  const trusted = new Map([[key.keyId, key.publicKey]]);
  const grant = { v: 1 as const, aud: 'web-1', iat: 1000, exp: 1300, nonce: 'a'.repeat(32), rid: 'r1', runAs: 'root', argv: ['id', '-u'], timeoutSec: 60 };

  test('a grant verifies only with the key that signed it and only unmodified', () => {
    const signed = signGrant(grant, key);
    const ok = verifyGrant(signed, trusted);
    expect(ok.ok && ok.grant.argv).toEqual(['id', '-u']);

    const other = generateSigningKey();
    expect(verifyGrant(signed, new Map([[other.keyId, other.publicKey]])).ok).toBe(false);
    // same key id, another key: the signature decides, not the label
    expect(verifyGrant(signed, new Map([[key.keyId, other.publicKey]])).ok).toBe(false);

    const tampered = { ...signed, g: Buffer.from(JSON.stringify({ ...grant, argv: ['rm', '-rf', '/'] })).toString('base64url') };
    expect(verifyGrant(tampered, trusted).ok).toBe(false);
    expect(verifyGrant({ ...signed, s: signGrant({ ...grant, argv: ['x'] }, key).s }, trusted).ok).toBe(false);
    expect(verifyGrant({ g: 'not base64 json', s: signed.s, k: signed.k }, trusted).ok).toBe(false);
  });
});
