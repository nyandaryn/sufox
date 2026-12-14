/**
 * Disposable Linux targets for integration and security tests: a container with sshd, sudo and one
 * unprivileged user whose password is a canary generated for the test run. Never a real server.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { cleanEnv, systemBinary } from '@sufox/platform';
import { fingerprint, type SshTarget } from '@sufox/ssh';

export type Distro = 'debian' | 'alpine' | 'ubuntu';

const FIXTURES = join(import.meta.dir, '..', 'fixtures', 'target');
const IMAGES: Record<Distro, { file: string; base?: string }> = {
  debian: { file: 'Containerfile.apt' },
  ubuntu: { file: 'Containerfile.apt', base: 'docker.io/library/ubuntu:24.04' },
  alpine: { file: 'Containerfile.apk' },
};

function sh(cmd: string[], input?: string): { code: number; out: string; err: string } {
  const r = Bun.spawnSync(cmd, input === undefined ? {} : { stdin: new TextEncoder().encode(input) });
  return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
}

export function podmanAvailable(): boolean {
  try {
    return sh(['podman', 'version', '--format', '{{.Client.Version}}']).code === 0;
  } catch {
    return false;
  }
}

export function requestedDistros(): Distro[] {
  const env = process.env.SUFOX_TEST_DISTROS;
  const all: Distro[] = ['debian', 'alpine', 'ubuntu'];
  if (!env) return all;
  return env.split(',').filter((d): d is Distro => (all as string[]).includes(d));
}

export interface TestTarget {
  distro: Distro;
  name: string;
  port: number;
  password: string;
  /** A second canary that is never the right password. */
  wrongPassword: string;
  target: SshTarget;
  keyFile: string;
  ctx: { sshBinary: string; runtimeDir: string; baseEnv: Record<string, string>; sudoPath: string };
  sudoers(content: string): void;
  exec(cmd: string): { code: number; out: string; err: string };
  stop(): void;
}

function ensureImage(distro: Distro): string {
  const tag = `localhost/sufox-target-${distro}:latest`;
  if (sh(['podman', 'image', 'exists', tag]).code === 0) return tag;
  const spec = IMAGES[distro];
  const args = ['podman', 'build', '-q', '-t', tag, '-f', join(FIXTURES, spec.file)];
  if (spec.base) args.push('--build-arg', `BASE=${spec.base}`);
  args.push(FIXTURES);
  const r = sh(args);
  if (r.code !== 0) throw new Error(`image build failed: ${r.err}`);
  return tag;
}

export const DEFAULT_SUDOERS = 'deploy ALL=(ALL:ALL) ALL';

export async function startTarget(distro: Distro, opts: { shell?: string; mounts?: string[] } = {}): Promise<TestTarget> {
  const image = ensureImage(distro);
  const dir = mkdtempSync(join(tmpdir(), 'sufox-test-'));
  const keyFile = join(dir, 'id');
  const keygen = systemBinary('ssh-keygen') as string;
  if (sh([keygen, '-q', '-t', 'ed25519', '-N', '', '-C', 'sufox-test', '-f', keyFile]).code !== 0) {
    throw new Error('ssh-keygen failed');
  }
  // Characters that break naive quoting, on purpose.
  const password = `Canary-${crypto.randomUUID().slice(0, 13)} $x"y'z\\w`;
  const wrongPassword = `Wrong-${crypto.randomUUID().slice(0, 13)}`;
  const name = `sufox-test-${distro}-${crypto.randomUUID().slice(0, 8)}`;
  const env = ['-e', `TARGET_PASSWORD=${password}`, '-e', `TARGET_AUTHKEY=${readFileSync(`${keyFile}.pub`, 'utf8').trim()}`];
  if (opts.shell) env.push('-e', `TARGET_SHELL=${opts.shell}`);
  const mounts = (opts.mounts ?? []).flatMap((m) => ['-v', m]);
  const run = sh(['podman', 'run', '-d', '--rm', '--name', name, '-p', '127.0.0.1::22', '--security-opt', 'label=disable', ...mounts, ...env, image]);
  if (run.code !== 0) throw new Error(`podman run failed: ${run.err}`);
  const portOut = sh(['podman', 'port', name, '22/tcp']).out.trim();
  const port = Number(portOut.split(':').pop());
  const exec = (cmd: string) => sh(['podman', 'exec', name, 'sh', '-c', cmd]);

  // Wait for sshd and read its host keys from inside the container: an authenticated source for the pin.
  let hostKeys: SshTarget['hostKeys'] = [];
  for (let i = 0; i < 100; i++) {
    const keys = exec('cat /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null');
    const listening = exec('(command -v ss >/dev/null && ss -ltn | grep -q ":22 ") || pgrep sshd >/dev/null');
    if (keys.code === 0 && keys.out.trim() && listening.code === 0) {
      const [type, key] = keys.out.trim().split(/\s+/);
      hostKeys = [{ type: type as string, key: key as string, fingerprint: fingerprint(key as string) }];
      break;
    }
    await Bun.sleep(100);
  }
  if (hostKeys.length === 0) throw new Error('target did not come up');
  await Bun.sleep(300);

  const runtimeDir = join(dir, 'run');
  return {
    distro,
    name,
    port,
    password,
    wrongPassword,
    keyFile,
    target: {
      hostId: crypto.randomUUID(),
      hostname: '127.0.0.1',
      port,
      user: 'deploy',
      hostKeys,
      identityFiles: [keyFile],
      certificateFiles: [],
      useAgent: false,
    },
    ctx: { sshBinary: systemBinary('ssh') as string, runtimeDir, baseEnv: cleanEnv(), sudoPath: '/usr/bin/sudo' },
    sudoers(content: string) {
      const r = sh(['podman', 'exec', '-i', name, 'sh', '-c', 'cat > /etc/sudoers.d/sufox-test && chmod 440 /etc/sudoers.d/sufox-test && visudo -c -q'], `${content}\n`);
      if (r.code !== 0) throw new Error(`sudoers: ${r.err}${r.out}`);
    },
    exec,
    stop() {
      sh(['podman', 'rm', '-f', name]);
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
