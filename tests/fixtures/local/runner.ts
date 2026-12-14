/**
 * Runs one operation with the local executor, as the user this process runs as. Used inside a test
 * container (`tests/integration/local.test.ts`), never on the developer's computer.
 *   bun runner.ts '<operation as JSON>' [timeoutMs]      the password, if any, on stdin
 * Prints the outcome as JSON. The error is reduced to its code and message.
 */
import { localPrepare, type Operation, runLocalPrivileged, runOnTarget } from '@sufox/executor';

const op = JSON.parse(process.argv[2] as string) as Operation & { content?: string };
if (op.type === 'file') (op as { content: Uint8Array }).content = new TextEncoder().encode(op.content as unknown as string);
const password = (await new Response(Bun.stdin.stream()).text()).replace(/\n$/, '');
const env = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C', HOME: process.env.HOME ?? '/' };
const ac = new AbortController();
if (process.argv[4]) setTimeout(() => ac.abort(), Number(process.argv[4]));
const common = { timeoutMs: Number(process.argv[3] ?? 30_000), maxOutputBytes: 65536, signal: ac.signal, stopGraceMs: 3000 };
const outcome =
  op.type === 'exec'
    ? await runOnTarget({ hostId: 'local', hostname: 'localhost', port: 0, user: 'deploy', hostKeys: [], identityFiles: [], certificateFiles: [], useAgent: false }, op, {
        sshBinary: '/usr/bin/setsid',
        runtimeDir: '/tmp',
        baseEnv: env,
        sudoPath: '/usr/bin/sudo',
        prepare: localPrepare(env),
        ...common,
      })
    : await runLocalPrivileged(op, {
        setsidPath: '/usr/bin/setsid',
        sudoPath: '/usr/bin/sudo',
        env,
        ...(password ? { secret: async () => new TextEncoder().encode(password) } : {}),
        ...common,
      });
const { error, ...rest } = outcome as typeof outcome & { error?: { code: string; message: string } };
console.log(JSON.stringify({ ...rest, ...(error ? { error: { code: error.code, message: error.message } } : {}) }));
