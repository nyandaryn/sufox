/**
 * Copies one local file to a fresh private directory on the target, over the same pinned SSH connection
 * settings as everything else. Used once per server, by the owner's own login, to bring the Sufox Remote
 * gate program there. Nothing secret travels here.
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { SufoxError } from '@sufox/shared';
import { type PreparedSsh, prepareSsh, type SshTarget, shQuote } from '@sufox/ssh';

export interface UploadContext {
  sshBinary: string;
  runtimeDir: string;
  baseEnv: Record<string, string>;
  authSock?: string | undefined;
  timeoutMs?: number;
  prepare?: (target: SshTarget) => PreparedSsh;
}

export interface Uploaded {
  /** A directory only the login user can enter; the caller removes it. */
  dir: string;
  path: string;
  sha256: string;
  bytes: number;
}

const REMOTE = 'umask 077; d=$(mktemp -d /tmp/sufox-setup.XXXXXX) || exit 71; cat > "$d/$1" || { rm -rf "$d"; exit 72; }; printf "%s\\n" "$d"';

export async function sha256File(path: string): Promise<{ sha256: string; bytes: number }> {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const chunk of createReadStream(path)) {
    hash.update(chunk as Buffer);
    bytes += (chunk as Buffer).length;
  }
  return { sha256: hash.digest('hex'), bytes };
}

export async function uploadToTarget(target: SshTarget, localPath: string, name: string, ctx: UploadContext): Promise<Uploaded> {
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) throw new SufoxError('INVALID_REQUEST', 'invalid upload name');
  const { sha256, bytes } = await sha256File(localPath);
  const prepared = ctx.prepare ? ctx.prepare(target) : prepareSsh(target, { runtimeDir: ctx.runtimeDir, authSock: ctx.authSock, baseEnv: ctx.baseEnv });
  try {
    const command = `/bin/sh -c ${shQuote(REMOTE)} sufox ${shQuote(name)}`;
    // The first value of an option wins in ssh, so compression is on for this one connection.
    const proc = Bun.spawn([ctx.sshBinary, '-o', 'Compression=yes', ...prepared.args, command], { stdin: Bun.file(localPath), stdout: 'pipe', stderr: 'pipe', env: prepared.env });
    let timedOut = false;
    const timer = setTimeout(
      () => {
        timedOut = true;
        proc.kill('SIGKILL');
      },
      ctx.timeoutMs ?? 15 * 60_000,
    );
    const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    clearTimeout(timer);
    const dir = out.trim();
    if (timedOut) throw new SufoxError('SSH_FAILED', 'copying the program to the server took too long and was stopped');
    if (code !== 0 || !/^\/tmp\/sufox-setup\.[A-Za-z0-9]{6,}$/.test(dir)) {
      const why = err.trim().split('\n').pop()?.slice(0, 200) ?? '';
      throw new SufoxError('SSH_FAILED', `the program could not be copied to the server${why ? `: ${why}` : ''}`);
    }
    return { dir, path: `${dir}/${name}`, sha256, bytes };
  } finally {
    prepared.cleanup();
  }
}
