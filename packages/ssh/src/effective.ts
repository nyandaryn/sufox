/**
 * Effective settings of one alias, as OpenSSH itself computes them (`ssh -G`), and their classification:
 * what Sufox carries into its own connection, what it deliberately drops, and what makes a host
 * unsupported. `ssh -G` evaluates `Match exec` in the user's configuration, so it only runs when a human
 * asks for an import in the trusted UI, and never at execution time.
 */
import { existsSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { join } from 'node:path';
import { SufoxError } from '@sufox/shared';

export type FeatureClass = 'supported' | 'ignored' | 'unsupported';

export interface FeatureNote {
  option: string;
  value: string;
  class: FeatureClass;
  note: string;
}

export interface EffectiveConfig {
  alias: string;
  hostname: string;
  port: number;
  user: string;
  identityFiles: string[];
  certificateFiles: string[];
  /** `env`: the broker's SSH_AUTH_SOCK; a path: that socket; `none`: no agent. */
  identityAgent: 'env' | 'none' | string;
  features: FeatureNote[];
  /** False when any setting is classified `unsupported`. */
  supported: boolean;
}

export function parseSshG(output: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  for (const line of output.split(/\r?\n/)) {
    const sp = line.indexOf(' ');
    if (sp <= 0) continue;
    const key = line.slice(0, sp).toLowerCase();
    const value = line.slice(sp + 1).trim();
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  }
  return map;
}

function expandPath(p: string, ctx: { home: string; localUser: string; host: string; remoteUser: string }): string | null {
  let out = p;
  if (out === '~') out = ctx.home;
  else if (out.startsWith('~/')) out = join(ctx.home, out.slice(2));
  let bad = false;
  out = out.replace(/%(.)/g, (_m, t: string) => {
    switch (t) {
      case '%':
        return '%';
      case 'd':
        return ctx.home;
      case 'u':
        return ctx.localUser;
      case 'h':
        return ctx.host;
      case 'r':
        return ctx.remoteUser;
      default:
        bad = true;
        return '';
    }
  });
  if (bad || !out.startsWith('/')) return null;
  return out;
}

const none = (v: string | undefined) => v === undefined || v === '' || v.toLowerCase() === 'none';

export function classifyEffective(alias: string, map: Map<string, string[]>, env: { home?: string } = {}): EffectiveConfig {
  const first = (k: string) => map.get(k)?.[0];
  const hostname = first('hostname') ?? alias;
  const user = first('user') ?? userInfo().username;
  const port = Number(first('port') ?? 22);
  const home = env.home ?? homedir();
  const ctx = { home, localUser: userInfo().username, host: hostname, remoteUser: user };
  const features: FeatureNote[] = [];
  const add = (option: string, value: string, cls: FeatureClass, note: string) => features.push({ option, value, class: cls, note });

  const identityFiles: string[] = [];
  for (const raw of map.get('identityfile') ?? []) {
    const p = expandPath(raw, ctx);
    if (!p) {
      add('IdentityFile', raw, 'unsupported', 'uses a token Sufox does not expand');
      continue;
    }
    if (existsSync(p)) identityFiles.push(p);
  }
  const certificateFiles: string[] = [];
  for (const raw of map.get('certificatefile') ?? []) {
    const p = expandPath(raw, ctx);
    if (p && existsSync(p)) {
      certificateFiles.push(p);
      add('CertificateFile', raw, 'supported', 'user certificate is offered together with its key');
    }
  }

  let identityAgent: EffectiveConfig['identityAgent'] = 'env';
  const agent = first('identityagent');
  if (agent !== undefined) {
    if (agent.toLowerCase() === 'none') identityAgent = 'none';
    else if (agent === 'SSH_AUTH_SOCK' || agent === '$SSH_AUTH_SOCK') identityAgent = 'env';
    else {
      const p = expandPath(agent, ctx);
      if (p) {
        identityAgent = p;
        add('IdentityAgent', agent, 'supported', 'this agent socket is used for the connection');
      } else add('IdentityAgent', agent, 'unsupported', 'agent given by an environment variable or token');
    }
  }

  const pj = first('proxyjump');
  if (!none(pj)) add('ProxyJump', pj as string, 'unsupported', 'jump hosts are not supported in this release');
  const pc = first('proxycommand');
  if (!none(pc)) add('ProxyCommand', pc as string, 'unsupported', 'would run a local command chosen by configuration');
  const rc = first('remotecommand');
  if (!none(rc)) add('RemoteCommand', rc as string, 'unsupported', 'conflicts with the command Sufox sends');
  const hka = first('hostkeyalias');
  if (!none(hka)) add('HostKeyAlias', hka as string, 'ignored', 'Sufox pins the host key under its own name');
  for (const [key, label] of [
    ['controlpath', 'ControlPath'],
    ['controlmaster', 'ControlMaster'],
  ] as const) {
    const v = first(key);
    if (v !== undefined && !none(v) && v.toLowerCase() !== 'false' && v.toLowerCase() !== 'no') {
      add(label, v, 'ignored', 'shared connections are never used: each run opens its own');
    }
  }
  const lc = first('localcommand');
  if (!none(lc)) add('LocalCommand', lc as string, 'ignored', 'never run');
  for (const [key, label] of [
    ['forwardagent', 'ForwardAgent'],
    ['forwardx11', 'ForwardX11'],
  ] as const) {
    const v = first(key);
    if (v !== undefined && v.toLowerCase() !== 'no' && v.toLowerCase() !== 'false') {
      add(label, v, 'ignored', 'forwarding is always off');
    }
  }
  for (const [key, label] of [
    ['localforward', 'LocalForward'],
    ['remoteforward', 'RemoteForward'],
    ['dynamicforward', 'DynamicForward'],
    ['sendenv', 'SendEnv'],
    ['setenv', 'SetEnv'],
  ] as const) {
    for (const v of map.get(key) ?? []) add(label, v, 'ignored', 'not carried over');
  }
  const rt = first('requesttty');
  if (rt !== undefined && !['no', 'false', 'auto'].includes(rt.toLowerCase())) {
    add('RequestTTY', rt, 'ignored', 'commands always run without a terminal');
  }
  const shk = first('stricthostkeychecking');
  if (shk !== undefined && ['no', 'off', 'false', 'accept-new'].includes(shk.toLowerCase())) {
    add('StrictHostKeyChecking', shk, 'ignored', 'the host key is always checked against the one you verified');
  }
  const khc = first('knownhostscommand');
  if (!none(khc)) add('KnownHostsCommand', khc as string, 'ignored', 'host keys come only from the pin');
  for (const [key, label] of [
    ['pkcs11provider', 'PKCS11Provider'],
    ['securitykeyprovider', 'SecurityKeyProvider'],
  ] as const) {
    const v = first(key);
    if (!none(v) && v !== 'internal') {
      add(label, v as string, 'ignored', 'hardware keys work only through an SSH agent');
    }
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) add('Port', String(first('port')), 'unsupported', 'invalid port');

  return {
    alias,
    hostname,
    port,
    user,
    identityFiles,
    certificateFiles,
    identityAgent,
    features,
    supported: !features.some((f) => f.class === 'unsupported'),
  };
}

export interface ResolveOptions {
  sshBinary: string;
  env: Record<string, string>;
  configFile?: string;
  timeoutMs?: number;
}

/** Runs `ssh -G <alias>`. The alias must be a plain name: it can never be read as an option. */
export async function resolveEffective(alias: string, opts: ResolveOptions): Promise<EffectiveConfig> {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(alias)) throw new SufoxError('INVALID_REQUEST', 'invalid host alias');
  const args = ['-G'];
  if (opts.configFile) args.push('-F', opts.configFile);
  args.push('--', alias);
  const proc = Bun.spawn([opts.sshBinary, ...args], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: opts.env });
  const timer = setTimeout(() => proc.kill('SIGKILL'), opts.timeoutMs ?? 10_000);
  const [stdout, code] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  clearTimeout(timer);
  if (code !== 0) {
    throw new SufoxError('UNSUPPORTED_CONFIGURATION', 'OpenSSH could not evaluate the configuration for this alias');
  }
  return classifyEffective(alias, parseSshG(stdout));
}
