/** The real executor port: OpenSSH from a system directory, a clean environment, pinned host keys. */
import { chmodSync, existsSync, readFileSync } from 'node:fs';
import type { ExecutorPort, HostRecord, RunOptions } from '@sufox/core';
import { hostTarget } from '@sufox/core';
import { localPrepare, noNewPrivileges, type Operation, type Outcome, probeHost, runLocalPrivileged, runOnTarget, uploadToTarget } from '@sufox/executor';
import { cleanEnv, systemBinary } from '@sufox/platform';
import { SufoxError } from '@sufox/shared';
import { compareWithKnownHosts, discoverAliases, type PinnedHostKey, resolveEffective, scanHostKeys } from '@sufox/ssh';

export interface SystemExecutorOptions {
  runtimeDir: string;
  /** The broker's own ssh-agent socket, if any. */
  authSock: string | undefined;
  /** Test hook: an alternative OpenSSH client configuration file for alias discovery and `ssh -G`. */
  sshConfigFile?: string;
  knownHostsFile?: string;
}

function need(name: string): string {
  const path = systemBinary(name);
  if (!path) throw new SufoxError('UNSUPPORTED_CONFIGURATION', `no root-owned ${name} was found in the system directories`);
  return path;
}

export class SystemExecutor implements ExecutorPort {
  constructor(private readonly opts: SystemExecutorOptions) {}

  async run(host: HostRecord, op: Operation, o: RunOptions): Promise<Outcome> {
    const privileged = op.type === 'sudo' || op.type === 'file' || op.type === 'credential_test';
    if (privileged && !host.sudoPath) {
      return {
        kind: 'not_started',
        error: new SufoxError('UNSUPPORTED_CONFIGURATION', 'no root-owned sudo was found on this host when it was checked; check the host again in the Sufox UI'),
        passwordSent: false,
        durationMs: 0,
      };
    }
    if (host.kind === 'local') return this.runLocal(host, op, o);
    let sshBinary: string;
    try {
      sshBinary = need('ssh');
    } catch (e) {
      return { kind: 'not_started', error: e as SufoxError, passwordSent: false, durationMs: 0 };
    }
    const { target, authSock } = hostTarget(host, this.opts.authSock);
    return runOnTarget(target, op, {
      sshBinary,
      runtimeDir: this.opts.runtimeDir,
      baseEnv: cleanEnv(),
      authSock,
      sudoPath: host.sudoPath ?? '/usr/bin/sudo',
      timeoutMs: o.timeoutMs,
      maxOutputBytes: o.maxOutputBytes,
      ...(o.secret ? { secret: o.secret } : {}),
      ...(o.signal ? { signal: o.signal } : {}),
    });
  }

  /** This computer: unprivileged commands through the usual wrapper, sudo straight from the broker. */
  private async runLocal(host: HostRecord, op: Operation, o: RunOptions): Promise<Outcome> {
    let setsid: string;
    try {
      setsid = need('setsid');
    } catch (e) {
      return { kind: 'not_started', error: e as SufoxError, passwordSent: false, durationMs: 0 };
    }
    const env = cleanEnv();
    if (op.type === 'remote') {
      return { kind: 'not_started', error: new SufoxError('UNSUPPORTED_CONFIGURATION', 'this computer is used with its sudo password only'), passwordSent: false, durationMs: 0 };
    }
    if (op.type === 'exec') {
      const { target } = hostTarget(host, undefined);
      return runOnTarget(target, op, {
        sshBinary: setsid,
        runtimeDir: this.opts.runtimeDir,
        baseEnv: env,
        sudoPath: host.sudoPath ?? '/usr/bin/sudo',
        timeoutMs: o.timeoutMs,
        maxOutputBytes: o.maxOutputBytes,
        prepare: localPrepare(env),
        ...(o.signal ? { signal: o.signal } : {}),
      });
    }
    return runLocalPrivileged(op, {
      setsidPath: setsid,
      sudoPath: host.sudoPath as string,
      env,
      timeoutMs: o.timeoutMs,
      maxOutputBytes: o.maxOutputBytes,
      ...(o.secret ? { secret: o.secret } : {}),
      ...(o.signal ? { signal: o.signal } : {}),
    });
  }

  async probe(host: HostRecord) {
    if (host.kind === 'local') {
      const env = cleanEnv();
      const { target } = hostTarget(host, undefined);
      const result = await probeHost(target, { sshBinary: need('setsid'), runtimeDir: this.opts.runtimeDir, baseEnv: env, prepare: localPrepare(env) });
      if (noNewPrivileges()) {
        result.problems.push(
          'The Sufox broker runs with "no new privileges" (an old service set it, or a sandboxed program started the broker), so sudo cannot work from it. Run "sufox daemon stop", then "sufox init" to update its service and start it again.',
        );
      }
      return result;
    }
    const { target, authSock } = hostTarget(host, this.opts.authSock);
    return probeHost(target, { sshBinary: need('ssh'), runtimeDir: this.opts.runtimeDir, baseEnv: cleanEnv(), authSock });
  }

  scanKeys(hostname: string, port: number): Promise<PinnedHostKey[]> {
    return scanHostKeys(hostname, port, { keyscanBinary: need('ssh-keyscan'), env: cleanEnv() });
  }

  async knownHosts(hostname: string, port: number, keys: readonly PinnedHostKey[]) {
    const map = await compareWithKnownHosts(hostname, port, keys, {
      keygenBinary: need('ssh-keygen'),
      env: cleanEnv(),
      ...(this.opts.knownHostsFile ? { knownHostsFile: this.opts.knownHostsFile } : {}),
    });
    return Object.fromEntries(map);
  }

  discover() {
    return discoverAliases(this.opts.sshConfigFile ? { configFile: this.opts.sshConfigFile } : {});
  }

  resolve(alias: string) {
    return resolveEffective(alias, {
      sshBinary: need('ssh'),
      // `ssh -G` evaluates the user's configuration, including `Match exec`; it gets the user's HOME and nothing else.
      env: cleanEnv(),
      ...(this.opts.sshConfigFile ? { configFile: this.opts.sshConfigFile } : {}),
    });
  }

  async upload(host: HostRecord, localPath: string, name: string) {
    if (host.kind === 'local') throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'this computer is not set up by Sufox');
    const { target, authSock } = hostTarget(host, this.opts.authSock);
    return uploadToTarget(target, localPath, name, { sshBinary: need('ssh'), runtimeDir: this.opts.runtimeDir, baseEnv: cleanEnv(), authSock });
  }

  async generateKey(path: string, comment: string): Promise<string> {
    if (!/^[A-Za-z0-9._@-]+$/.test(comment)) throw new SufoxError('INVALID_REQUEST', 'invalid key comment');
    if (!existsSync(path)) {
      const proc = Bun.spawn([need('ssh-keygen'), '-q', '-t', 'ed25519', '-N', '', '-C', comment, '-f', path], { stdin: 'ignore', stdout: 'ignore', stderr: 'ignore', env: cleanEnv() });
      if ((await proc.exited) !== 0) throw new SufoxError('INTERNAL', 'the key could not be created');
      chmodSync(path, 0o600);
    }
    return readFileSync(`${path}.pub`, 'utf8').trim();
  }
}
