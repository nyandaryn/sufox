#!/usr/bin/env bun
/**
 * `sufox`: the command line client of the broker, plus the entry points of the broker itself
 * (`daemon run`) and of the MCP adapter (`mcp`).
 *
 * The CLI is an agent-channel client like any other: it can ask, read its own requests and cancel them.
 * It never reads a password and has no command that approves anything.
 */
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { type DoctorReport, runDaemon } from '@sufox/daemon';
import { noNewPrivileges } from '@sufox/executor';
import { RpcClient, socketAlive } from '@sufox/ipc';
import { runMcp } from '@sufox/mcp';
import { autostartState, cleanEnv, ensurePrivateDir, installAutostart, resolvePaths, systemBinary } from '@sufox/platform';
import {
  type AuditEventView,
  type BatchView,
  type BrokerStatus,
  displayCommand,
  EXIT,
  exitCodeFor,
  type HostInfoView,
  type HostView,
  isTerminal,
  type PermissionView,
  type RequestView,
  SufoxError,
  VERSION,
  visible,
} from '@sufox/shared';

const HELP = `sufox ${VERSION}: human-approved privileged access for AI agents

Usage: sufox <command> [options]

Run commands on a registered host (the owner approves in the Sufox desktop app):
  sufox exec <host> [--reason TEXT] -- <command> [args...]     as the SSH user
  sufox sudo <host> [--run-as USER] [--reason TEXT] -- <command> [args...]
  sufox batch <host> --file plan.json                          several sudo commands, one approval
  sufox write <host> <path> [--from FILE] [--mode 644]         replace a file as root (content from FILE or stdin)

Requests of this session:
  sufox requests list | show <id> | wait <id> | cancel <id>
  sufox permissions list | revoke <id>
  sufox audit [--limit N]

Hosts (registered and verified by the owner in the desktop app):
  sufox hosts list | info <host>
  sufox hosts import | configure <host>                        opens the desktop app

Setup and safety:
  sufox init                    create local state, start the broker, install autostart
  sufox doctor                  what works here and what it means for security
  sufox ui [view]               open the desktop app (requests|servers|activity|permissions|settings)
  sufox lock [reason]           refuse new requests and deny waiting ones until unlocked in the app
  sufox panic                   lock, revoke all permissions, stop running commands
  sufox daemon run|start|stop|status
  sufox mcp                     run the MCP server on stdio (for agents)
  sufox setup claude|codex|cursor [--print] [--scope user|project]

Options:
  --json            machine-readable output on stdout
  --wait SECONDS    how long exec/sudo/batch/write wait for a final state (0: return at once)
  --timeout SECONDS time limit of the remote command
  -h, --help        this text

Exit status: 0 success; the remote command's own status when it ran and failed; 64 usage; 65 denied;
66 timed out; 69 broker unavailable or locked; 70 internal; 75 still waiting; 76 outcome unknown; 78 not set up.
`;

interface Parsed {
  positional: string[];
  rest: string[];
  flags: Map<string, string | true>;
}

const VALUE_FLAGS = new Set(['reason', 'run-as', 'wait', 'timeout', 'file', 'from', 'mode', 'limit', 'scope']);

function parseArgs(argv: string[]): Parsed {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  let rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === '--') {
      rest = argv.slice(i + 1);
      break;
    }
    if (a === '-h') flags.set('help', true);
    else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = eq > 0 ? a.slice(2, eq) : a.slice(2);
      if (eq > 0) flags.set(name, a.slice(eq + 1));
      else if (VALUE_FLAGS.has(name)) {
        const v = argv[++i];
        if (v === undefined) throw new SufoxError('INVALID_REQUEST', `--${name} needs a value`);
        flags.set(name, v);
      } else flags.set(name, true);
    } else positional.push(a);
  }
  return { positional, rest, flags };
}

const out = (text: string) => process.stdout.write(text.endsWith('\n') ? text : `${text}\n`);
const err = (text: string) => process.stderr.write(text.endsWith('\n') ? text : `${text}\n`);

function selfCommand(): string[] {
  return /\.(ts|js|mjs)$/.test(Bun.main) ? [process.execPath, Bun.main] : [process.execPath];
}

async function connect(): Promise<RpcClient> {
  const client = await RpcClient.connect(resolvePaths().agentSocket);
  await client.call('hello', { client: { kind: 'cli', version: VERSION } });
  return client;
}

function strFlag(p: Parsed, name: string): string | undefined {
  const v = p.flags.get(name);
  return typeof v === 'string' ? v : undefined;
}

function numFlag(p: Parsed, name: string, min: number, max: number): number | undefined {
  const v = strFlag(p, name);
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw new SufoxError('INVALID_REQUEST', `--${name} must be a number between ${min} and ${max}`);
  return n;
}

function table(rows: string[][]): string {
  const widths: number[] = [];
  for (const r of rows) {
    for (const [i, c] of r.entries()) widths[i] = Math.max(widths[i] ?? 0, c.length);
  }
  return rows
    .map((r) =>
      r
        .map((c, i) => (i === r.length - 1 ? c : c.padEnd(widths[i] ?? 0)))
        .join('  ')
        .trimEnd(),
    )
    .join('\n');
}

function describe(r: RequestView): string {
  if (r.kind === 'file_write') return `write ${visible(r.path ?? '')}`;
  return `${r.kind === 'sudo' ? `sudo${r.runAs && r.runAs !== 'root' ? ` -u ${r.runAs}` : ''} ` : ''}${displayCommand([r.command ?? '', ...r.args])}`;
}

/** Exit status for a finished (or still open) request. */
function statusOf(r: RequestView): number {
  if (!isTerminal(r.status)) return EXIT.PENDING;
  if (r.status === 'succeeded') return 0;
  if (r.error) return exitCodeFor(r.error.code);
  if (typeof r.exitCode === 'number' && r.exitCode > 0 && r.exitCode < 256) return r.exitCode;
  return EXIT.INTERNAL;
}

function printRequest(r: RequestView, json: boolean): number {
  if (json) {
    out(JSON.stringify(r, null, 2));
    return statusOf(r);
  }
  if (!isTerminal(r.status)) {
    err(`sufox: request ${r.requestId} is ${r.status === 'pending_approval' ? 'still waiting for approval in the Sufox app' : 'running'}.`);
    err(`       Continue with: sufox requests wait ${r.requestId}`);
    return EXIT.PENDING;
  }
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write(r.stderr);
  if (r.truncated) err('sufox: output was truncated');
  if (r.error) err(`sufox: ${r.error.code}: ${r.error.message}`);
  else if (r.status === 'failed') err(`sufox: the command exited with status ${r.exitCode}`);
  return statusOf(r);
}

async function follow(client: RpcClient, first: RequestView, waitSec: number | undefined, json: boolean): Promise<RequestView> {
  let r = first;
  if (isTerminal(r.status)) return r;
  // On a terminal a person is watching: wait for the end. Otherwise stay inside typical tool time limits.
  const budgetMs = waitSec !== undefined ? waitSec * 1000 : process.stdout.isTTY ? 2 * 3600_000 : 100_000;
  if (budgetMs === 0) return r;
  if (!json && r.status === 'pending_approval') {
    err(`sufox: waiting for approval in the Sufox app: ${describe(r)} on ${r.host} (request ${r.requestId})`);
    if (r.uiConnected === false) err('sufox: the desktop app is not open; it has been asked to start');
  }
  let cancelled = false;
  const onSigint = () => {
    if (cancelled) process.exit(130);
    cancelled = true;
    void client.call<RequestView>('request.cancel', { requestId: r.requestId }).catch(() => {});
  };
  process.on('SIGINT', onSigint);
  const deadline = Date.now() + budgetMs;
  try {
    while (!isTerminal(r.status) && Date.now() < deadline) {
      const waitMs = Math.min(60_000, Math.max(1, deadline - Date.now()));
      r = await client.call<RequestView>('request.wait', { requestId: r.requestId, waitMs }, waitMs + 15_000);
    }
  } finally {
    process.off('SIGINT', onSigint);
  }
  return r;
}

async function cmdRun(kind: 'exec' | 'sudo', p: Parsed, json: boolean): Promise<number> {
  const host = p.positional[1];
  const argv = p.rest.length > 0 ? p.rest : p.positional.slice(2);
  if (!host || argv.length === 0) throw new SufoxError('INVALID_REQUEST', `usage: sufox ${kind} <host> -- <command> [args...]`);
  const timeout = numFlag(p, 'timeout', 1, 3600);
  const client = await connect();
  try {
    const created = await client.call<RequestView>('request.create', {
      kind,
      host,
      command: argv[0],
      args: argv.slice(1),
      ...(strFlag(p, 'run-as') ? { runAs: strFlag(p, 'run-as') } : {}),
      ...(strFlag(p, 'reason') ? { reason: strFlag(p, 'reason') } : {}),
      ...(timeout ? { timeoutMs: timeout * 1000 } : {}),
    });
    return printRequest(await follow(client, created, numFlag(p, 'wait', 0, 7200), json), json);
  } finally {
    client.close();
  }
}

function printBatch(b: BatchView, json: boolean): number {
  if (json) out(JSON.stringify(b, null, 2));
  else {
    out(`batch ${b.batchId} on ${b.host}: ${b.status}`);
    for (const r of b.items) {
      out(`  [${r.status}] ${describe(r)}${typeof r.exitCode === 'number' ? ` (exit ${r.exitCode})` : ''}${r.error ? `: ${r.error.code}` : ''}`);
      if (r.stdout) out(r.stdout.replace(/^/gm, '      ').trimEnd());
      if (r.stderr) err(r.stderr.replace(/^/gm, '      ').trimEnd());
    }
  }
  if (b.status === 'completed') return 0;
  if (b.status === 'pending_approval' || b.status === 'running') return EXIT.PENDING;
  if (b.status === 'expired') return EXIT.TIMEOUT;
  if (b.status === 'stopped') {
    const failed = b.items.find((i) => isTerminal(i.status) && i.status !== 'succeeded' && i.status !== 'cancelled');
    return failed ? statusOf(failed) : EXIT.INTERNAL;
  }
  return EXIT.DENIED;
}

async function cmdBatch(p: Parsed, json: boolean): Promise<number> {
  const host = p.positional[1];
  const file = strFlag(p, 'file');
  if (!host) throw new SufoxError('INVALID_REQUEST', 'usage: sufox batch <host> --file plan.json   (plan: {"commands": [{"command": "...", "args": [...]}], "reason": "..."})');
  let plan: { commands?: { command: string; args?: string[]; runAs?: string }[]; reason?: string; stopOnFailure?: boolean };
  try {
    plan = JSON.parse(file ? readFileSync(file, 'utf8') : await Bun.stdin.text());
  } catch {
    throw new SufoxError('INVALID_REQUEST', 'the plan is not valid JSON');
  }
  if (!Array.isArray(plan.commands)) throw new SufoxError('INVALID_REQUEST', 'the plan needs a "commands" array');
  const client = await connect();
  try {
    let b = await client.call<BatchView>('request.createBatch', {
      host,
      items: plan.commands.map((c) => ({ command: c.command, args: c.args ?? [], ...(c.runAs ? { runAs: c.runAs } : {}) })),
      ...((strFlag(p, 'reason') ?? plan.reason) ? { reason: strFlag(p, 'reason') ?? plan.reason } : {}),
      stopOnFailure: plan.stopOnFailure ?? true,
    });
    const waitSec = numFlag(p, 'wait', 0, 7200);
    const budgetMs = waitSec !== undefined ? waitSec * 1000 : process.stdout.isTTY ? 2 * 3600_000 : 100_000;
    if (!json && budgetMs > 0) err(`sufox: waiting for approval of ${b.items.length} command(s) on ${b.host} in the Sufox app (batch ${b.batchId})`);
    const deadline = Date.now() + budgetMs;
    while ((b.status === 'pending_approval' || b.status === 'running') && Date.now() < deadline) {
      const waitMs = Math.min(60_000, Math.max(1, deadline - Date.now()));
      b = await client.call<BatchView>('batch.get', { batchId: b.batchId, waitMs }, waitMs + 15_000);
    }
    return printBatch(b, json);
  } finally {
    client.close();
  }
}

async function cmdWrite(p: Parsed, json: boolean): Promise<number> {
  const host = p.positional[1];
  const path = p.positional[2];
  if (!host || !path) throw new SufoxError('INVALID_REQUEST', 'usage: sufox write <host> <path> [--from FILE] [--mode 644]   (content from FILE or stdin)');
  const from = strFlag(p, 'from');
  const content = from ? readFileSync(from, 'utf8') : await Bun.stdin.text();
  const client = await connect();
  try {
    const created = await client.call<RequestView>('request.createFileWrite', {
      host,
      path,
      content,
      ...(strFlag(p, 'mode') ? { mode: strFlag(p, 'mode') } : {}),
      ...(strFlag(p, 'reason') ? { reason: strFlag(p, 'reason') } : {}),
    });
    return printRequest(await follow(client, created, numFlag(p, 'wait', 0, 7200), json), json);
  } finally {
    client.close();
  }
}

async function cmdRequests(p: Parsed, json: boolean): Promise<number> {
  const sub = p.positional[1] ?? 'list';
  const id = p.positional[2];
  const client = await connect();
  try {
    if (sub === 'list') {
      const list = await client.call<RequestView[]>('request.list', { limit: numFlag(p, 'limit', 1, 200) ?? 30 });
      if (json) out(JSON.stringify(list, null, 2));
      else if (list.length === 0) out('No requests in this session.');
      else out(table([['ID', 'STATUS', 'HOST', 'COMMAND'], ...list.map((r) => [r.requestId, r.status, r.host, describe(r)])]));
      return 0;
    }
    if (!id) throw new SufoxError('INVALID_REQUEST', `usage: sufox requests ${sub} <request-id>`);
    if (sub === 'show') {
      const r = await client.call<RequestView>('request.get', { requestId: id });
      if (json) out(JSON.stringify(r, null, 2));
      else {
        out(`${r.requestId}  ${r.status}  ${r.host}  ${describe(r)}`);
        if (r.reason) out(`reason: ${visible(r.reason)}`);
        out(`risk: ${r.risk.level}${r.risk.reasons.length ? ` (${r.risk.reasons.join(' ')})` : ''}`);
        if (r.error) out(`error: ${r.error.code}: ${r.error.message}`);
        if (typeof r.exitCode === 'number') out(`exit status: ${r.exitCode}`);
      }
      return 0;
    }
    if (sub === 'wait') return printRequest(await follow(client, await client.call<RequestView>('request.get', { requestId: id }), numFlag(p, 'wait', 0, 7200), json), json);
    if (sub === 'cancel') {
      const r = await client.call<RequestView>('request.cancel', { requestId: id });
      if (json) out(JSON.stringify(r, null, 2));
      else out(r.status === 'executing' ? `Asked the server to stop request ${id}; check it with: sufox requests wait ${id}` : `Request ${id}: ${r.status}`);
      return 0;
    }
    throw new SufoxError('INVALID_REQUEST', 'usage: sufox requests list | show <id> | wait <id> | cancel <id>');
  } finally {
    client.close();
  }
}

async function cmdHosts(p: Parsed, json: boolean): Promise<number> {
  const sub = p.positional[1] ?? 'list';
  const client = await connect();
  try {
    if (sub === 'list') {
      const hosts = await client.call<HostView[]>('hosts.list');
      if (json) out(JSON.stringify(hosts, null, 2));
      else if (hosts.length === 0) out('No hosts are registered. Add one in the desktop app: sufox hosts import');
      else
        out(
          table([
            ['HOST', 'ENVIRONMENT', 'MODE', 'STATE', 'SUDO'],
            ...hosts.map((h) => [h.alias, h.environment, h.mode, !h.enabled ? 'disabled' : h.verified ? 'verified' : 'not verified', h.privilegedReady ? 'ready' : 'not set up']),
          ]),
        );
      return 0;
    }
    if (sub === 'info') {
      const host = p.positional[2];
      if (!host) throw new SufoxError('INVALID_REQUEST', 'usage: sufox hosts info <host>');
      const h = await client.call<HostInfoView>('hosts.get', { host });
      if (json) out(JSON.stringify(h, null, 2));
      else {
        out(
          table([
            ['host', h.alias],
            ['address', `${h.sshUser}@${h.hostname}:${h.port}`],
            ['host key', h.hostKeyFingerprint],
            ['environment', h.environment],
            ['mode', h.mode],
            ['state', !h.enabled ? 'disabled' : h.verified ? 'verified' : 'not verified'],
            ['sudo', h.privilegedReady ? 'ready' : 'not set up'],
            ['exec policy', h.execPolicy],
          ]),
        );
        if (h.allowedActions) out(`allowed actions:\n${h.allowedActions.map((a) => `  ${displayCommand(a)}`).join('\n') || '  (none)'}`);
      }
      return 0;
    }
    if (sub === 'import' || sub === 'configure') {
      const host = p.positional[2];
      if (sub === 'configure' && !host) throw new SufoxError('INVALID_REQUEST', 'usage: sufox hosts configure <host>');
      const res = await client.call<{ opened: boolean; detail: string }>('ui.open', { view: 'servers', ...(host ? { host } : {}) });
      if (json) out(JSON.stringify(res, null, 2));
      else if (res.opened) out('Opened the Sufox desktop app. Hosts are verified and credentials are entered there; the command line never reads a password.');
      else err(`sufox: the desktop app could not be opened: ${res.detail}`);
      return res.opened ? 0 : EXIT.UNAVAILABLE;
    }
    throw new SufoxError('INVALID_REQUEST', 'usage: sufox hosts list | info <host> | import | configure <host>');
  } finally {
    client.close();
  }
}

async function cmdPermissions(p: Parsed, json: boolean): Promise<number> {
  const sub = p.positional[1] ?? 'list';
  const client = await connect();
  try {
    if (sub === 'list') {
      const list = await client.call<PermissionView[]>('permissions.list');
      if (json) out(JSON.stringify(list, null, 2));
      else if (list.length === 0) out('No permissions in this session. They are granted by the owner in the desktop app.');
      else
        out(
          table([
            ['ID', 'HOST', 'COMMAND', 'EXPIRES', 'USED', 'STATE'],
            ...list.map((x) => [
              x.id,
              x.host,
              `${x.kind === 'sudo' ? 'sudo ' : ''}${x.argv.map((c) => c.eq ?? (c.oneOf ? `{${c.oneOf.join('|')}}` : `/${c.pattern}/`)).join(' ')}`,
              x.expiresAt,
              `${x.usedCount}${x.usageLimit ? `/${x.usageLimit}` : ''}`,
              x.active ? 'active' : x.revokedAt ? 'revoked' : 'ended',
            ]),
          ]),
        );
      return 0;
    }
    if (sub === 'revoke') {
      const id = p.positional[2];
      if (!id) throw new SufoxError('INVALID_REQUEST', 'usage: sufox permissions revoke <id>');
      const res = await client.call<PermissionView>('permissions.revoke', { permissionId: id });
      if (json) out(JSON.stringify(res, null, 2));
      else out(`Permission ${id} revoked.`);
      return 0;
    }
    throw new SufoxError('INVALID_REQUEST', 'usage: sufox permissions list | revoke <id>');
  } finally {
    client.close();
  }
}

async function cmdAudit(p: Parsed, json: boolean): Promise<number> {
  const client = await connect();
  try {
    const events = await client.call<AuditEventView[]>('audit.list', { limit: numFlag(p, 'limit', 1, 200) ?? 50 });
    if (json) out(JSON.stringify(events, null, 2));
    else if (events.length === 0) out('No events for this session. The full log is in the desktop app (Activity).');
    else {
      out(
        table(
          events.map((e) => {
            const d = e.details as { argv?: string[]; path?: string; status?: string; code?: string };
            return [e.ts, e.type, e.hostAlias ?? '-', d.argv ? displayCommand(d.argv) : (d.path ?? ''), d.code ?? d.status ?? ''];
          }),
        ),
      );
      out('\nEvents of this session only. The full log is in the desktop app (Activity).');
    }
    return 0;
  } finally {
    client.close();
  }
}

function printDoctor(report: DoctorReport): void {
  const mark = { ok: ' ok ', warn: 'warn', fail: 'FAIL', info: 'info' } as const;
  for (const i of report.items) out(`[${mark[i.status]}] ${i.title}: ${i.detail}`);
  out(report.ok ? '\nNo blocking problems.' : '\nThere are blocking problems (FAIL).');
}

async function cmdDoctor(json: boolean): Promise<number> {
  let client: RpcClient;
  try {
    client = await connect();
  } catch (e) {
    const auto = await autostartState();
    const report = {
      version: VERSION,
      ok: false,
      items: [
        {
          id: 'broker',
          status: 'fail' as const,
          title: 'Broker',
          detail: `not running. Start it with \`sufox daemon start\`${auto.installed ? ' (the systemd unit is installed but not active: `systemctl --user status sufox`)' : ' or set it up with `sufox init`'}`,
        },
      ],
    };
    if (json) out(JSON.stringify(report, null, 2));
    else printDoctor(report);
    void e;
    return EXIT.UNAVAILABLE;
  }
  try {
    const report = await client.call<DoctorReport>('doctor.run', {}, 60_000);
    if (json) out(JSON.stringify(report, null, 2));
    else printDoctor(report);
    return report.ok ? 0 : EXIT.CONFIG;
  } finally {
    client.close();
  }
}

const PASS_ENV = [
  'XDG_RUNTIME_DIR',
  'XDG_DATA_HOME',
  'XDG_CONFIG_HOME',
  'SUFOX_HOME',
  'SSH_AUTH_SOCK',
  'DISPLAY',
  'WAYLAND_DISPLAY',
  'XDG_SESSION_TYPE',
  'XDG_CURRENT_DESKTOP',
  'DBUS_SESSION_BUS_ADDRESS',
  'XAUTHORITY',
  'XDG_DATA_DIRS',
  'LANG',
];

async function waitForSocket(path: string, ms: number): Promise<boolean> {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if (await socketAlive(path, 300)) return true;
    await new Promise((r) => setTimeout(r, 150));
  }
  return false;
}

/** Starts the broker as a transient systemd user unit, outside the caller's process tree. */
async function startTransient(pass: Record<string, string | undefined>): Promise<boolean> {
  const systemdRun = systemBinary('systemd-run');
  if (!systemdRun) return false;
  const env = Object.entries(pass).flatMap(([k, v]) => (v === undefined ? [] : [`--setenv=${k}=${v}`]));
  const run = Bun.spawn([systemdRun, '--user', '--collect', '--quiet', '--unit=sufox-broker', ...env, '--', ...selfCommand(), 'daemon', 'run'], {
    stdin: 'ignore',
    stdout: 'ignore',
    stderr: 'ignore',
    env: cleanEnv({ DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS, XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR }),
  });
  return (await run.exited) === 0;
}

async function startDetached(): Promise<boolean> {
  const paths = resolvePaths();
  if (await socketAlive(paths.agentSocket)) return true;
  ensurePrivateDir(paths.dataDir);
  const pass: Record<string, string | undefined> = {};
  // The broker gets a fixed, small environment: nothing the caller exported can load code into it.
  for (const k of PASS_ENV) pass[k] = process.env[k];
  // A child keeps "no new privileges", and with it sudo on this computer cannot work. A caller that has it
  // (an agent inside a sandboxed app such as the ChatGPT desktop app) has the user's systemd start the broker.
  if (noNewPrivileges() && (await startTransient(pass))) return waitForSocket(paths.agentSocket, 8000);
  const log = openSync(join(paths.dataDir, 'daemon.log'), 'a', 0o600);
  const setsid = systemBinary('setsid');
  const proc = Bun.spawn([...(setsid ? [setsid] : []), ...selfCommand(), 'daemon', 'run'], { stdin: 'ignore', stdout: log, stderr: log, env: cleanEnv(pass) });
  proc.unref();
  return waitForSocket(paths.agentSocket, 8000);
}

/** The systemd user unit runs the broker of the default paths; one with its own SUFOX_HOME is not its. */
const ownsUnit = () => !process.env.SUFOX_HOME;

async function cmdDaemon(p: Parsed, json: boolean): Promise<number> {
  const sub = p.positional[1];
  const paths = resolvePaths();
  if (sub === 'run') {
    ensurePrivateDir(paths.runtimeDir);
    writeFileSync(join(paths.runtimeDir, 'daemon.pid'), `${process.pid}\n`, { mode: 0o600 });
    await runDaemon();
    return 0;
  }
  if (sub === 'start') {
    if (await socketAlive(paths.agentSocket)) {
      out('The broker is already running.');
      return 0;
    }
    const auto = await autostartState();
    let ok = false;
    if (auto.installed && ownsUnit()) {
      const systemctl = systemBinary('systemctl');
      if (systemctl) {
        await Bun.spawn([systemctl, '--user', 'start', 'sufox.service'], { stdin: 'ignore', stdout: 'ignore', stderr: 'ignore' }).exited;
        ok = await waitForSocket(paths.agentSocket, 8000);
      }
    }
    if (!ok) ok = await startDetached();
    if (ok) out('The broker is running.');
    else err(`sufox: the broker did not start; see ${join(paths.dataDir, 'daemon.log')}`);
    return ok ? 0 : EXIT.UNAVAILABLE;
  }
  if (sub === 'stop') {
    const auto = await autostartState();
    const systemctl = systemBinary('systemctl');
    if (auto.active && systemctl && ownsUnit()) await Bun.spawn([systemctl, '--user', 'stop', 'sufox.service'], { stdin: 'ignore', stdout: 'ignore', stderr: 'ignore' }).exited;
    else {
      try {
        const pid = Number(readFileSync(join(paths.runtimeDir, 'daemon.pid'), 'utf8').trim());
        if (pid > 1) process.kill(pid, 'SIGTERM');
      } catch {
        // not running
      }
    }
    const until = Date.now() + 5000;
    while (Date.now() < until && (await socketAlive(paths.agentSocket, 200))) await new Promise((r) => setTimeout(r, 100));
    rmSync(join(paths.runtimeDir, 'daemon.pid'), { force: true });
    out('The broker is stopped. Requests that were waiting are closed; nothing is resumed on the next start.');
    return 0;
  }
  if (sub === 'status') {
    try {
      const client = await connect();
      const s = await client.call<BrokerStatus>('broker.status');
      client.close();
      if (json) out(JSON.stringify({ running: true, ...s }, null, 2));
      else
        out(
          `running (version ${s.version})${s.locked ? `, LOCKED: ${s.lockReason}` : ''}, desktop app ${s.uiConnected ? 'connected' : 'not connected'}, ${s.pendingRequests} request(s) waiting${s.insecureDevMode ? ', INSECURE DEVELOPMENT MODE' : ''}`,
        );
      return 0;
    } catch {
      if (json) out(JSON.stringify({ running: false }));
      else out('not running');
      return EXIT.UNAVAILABLE;
    }
  }
  throw new SufoxError('INVALID_REQUEST', 'usage: sufox daemon run | start | stop | status');
}

async function cmdInit(p: Parsed, json: boolean): Promise<number> {
  const paths = resolvePaths();
  for (const dir of [paths.dataDir, paths.configDir, paths.runtimeDir, paths.keysDir]) ensurePrivateDir(dir);
  const steps: string[] = [`state: ${paths.dataDir} (private to your user)`];
  let running = await socketAlive(paths.agentSocket);
  if (!p.flags.has('no-autostart') && process.platform === 'linux') {
    const self = selfCommand();
    const res = await installAutostart(self[0] as string, [...self.slice(1), 'daemon', 'run']);
    steps.push(res.ok ? `autostart: systemd user unit ${res.path}` : `autostart: not installed (${res.detail || 'systemd user manager not available'})`);
    if (res.ok) running = await waitForSocket(paths.agentSocket, 8000);
  }
  if (!running) running = await startDetached();
  steps.push(running ? 'broker: running' : 'broker: did not start');
  if (json) out(JSON.stringify({ ok: running, steps }, null, 2));
  else {
    for (const s of steps) out(s);
    if (running) {
      out('');
      await cmdDoctor(false);
      out('\nNext: add a server in the desktop app (`sufox hosts import`), then connect your agent (`sufox setup claude`).');
    }
  }
  return running ? 0 : EXIT.UNAVAILABLE;
}

const AGENT_NOTE = `## Privileged commands on servers: use Sufox

- Use the \`sufox\` MCP tools (\`list_hosts\`, \`exec\`, \`sudo_exec\`, \`sudo_batch\`, \`write_file\`, \`request_status\`) for anything on a registered server that needs sudo. The owner approves each request in the Sufox desktop app.
- Never ask for, read, store or type a sudo password, and never run \`sudo -S\`, \`ssh host sudo ...\` or similar directly.
- One command per request, with its arguments as a list. No shell command lines (\`sh -c\`, pipes, \`&&\`). To change a file use \`write_file\`.
- If a request is denied, stop and ask the user. Do not rephrase it or try another route.
- If the result is \`unknown\`, check the state on the server before running anything again.
`;

async function which(name: string): Promise<string | null> {
  for (const dir of (process.env.PATH ?? '').split(':')) {
    if (dir && existsSync(join(dir, name))) return join(dir, name);
  }
  return null;
}

async function cmdSetup(p: Parsed, json: boolean): Promise<number> {
  const agent = p.positional[1];
  const print = p.flags.has('print');
  const scope = strFlag(p, 'scope') ?? 'user';
  if (scope !== 'user' && scope !== 'project') throw new SufoxError('INVALID_REQUEST', '--scope must be user or project');
  const self = selfCommand();
  const server = { command: self[0] as string, args: [...self.slice(1), 'mcp'] };
  const result: { agent: string; action: string; command?: string[]; file?: string; config?: unknown; ok: boolean; note?: string } = { agent: agent ?? '', action: 'none', ok: false };

  if (agent === 'claude' || agent === 'codex') {
    const argv =
      agent === 'claude'
        ? ['claude', 'mcp', 'add', '--scope', scope, '--transport', 'stdio', 'sufox', '--', server.command, ...server.args]
        : ['codex', 'mcp', 'add', 'sufox', '--', server.command, ...server.args];
    result.command = argv;
    const bin = await which(agent);
    if (print || !bin) {
      result.action = 'print';
      result.ok = print;
      if (!bin && !print) result.note = `${agent} was not found in PATH; run the command yourself where it is installed`;
    } else {
      const proc = Bun.spawn([bin, ...argv.slice(1)], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
      const [so, se, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
      result.action = 'ran';
      result.ok = code === 0;
      result.note = (so + se).trim().split('\n').slice(-2).join(' ');
    }
  } else if (agent === 'cursor') {
    const file = scope === 'project' ? join(process.cwd(), '.cursor', 'mcp.json') : join(homedir(), '.cursor', 'mcp.json');
    result.file = file;
    let config: { mcpServers?: Record<string, unknown> } = {};
    if (existsSync(file)) {
      try {
        config = JSON.parse(readFileSync(file, 'utf8'));
      } catch {
        throw new SufoxError('INVALID_REQUEST', `${file} is not valid JSON; fix it or add the server by hand`);
      }
    }
    config.mcpServers = { ...(config.mcpServers ?? {}), sufox: server };
    result.config = { mcpServers: { sufox: server } };
    if (print) {
      result.action = 'print';
      result.ok = true;
    } else {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`);
      result.action = 'wrote';
      result.ok = true;
    }
  } else throw new SufoxError('INVALID_REQUEST', 'usage: sufox setup claude | codex | cursor [--print] [--scope user|project]');

  if (json) {
    out(JSON.stringify({ ...result, instructions: AGENT_NOTE }, null, 2));
    return result.ok ? 0 : EXIT.CONFIG;
  }
  if (result.command) out(`${result.action === 'ran' ? (result.ok ? 'Ran' : 'Failed') : 'Run'}: ${displayCommand(result.command)}`);
  if (result.file) out(`${result.action === 'wrote' ? 'Wrote' : 'Add to'} ${result.file}:\n${JSON.stringify(result.config, null, 2)}`);
  if (result.note) out(result.note);
  out(`\nSuggested instructions for the agent (${agent === 'claude' ? 'CLAUDE.md' : agent === 'codex' ? 'AGENTS.md' : '.cursor/rules'}):\n\n${AGENT_NOTE}`);
  out("Sufox cannot stop an agent that has its own shell from running ssh or sudo directly. Keep sudo passwords out of the agent's reach and see docs/security.md.");
  return result.ok ? 0 : EXIT.CONFIG;
}

async function simple<T>(method: string, params: unknown, json: boolean, human: (r: T) => string): Promise<number> {
  const client = await connect();
  try {
    const res = await client.call<T>(method, params);
    out(json ? JSON.stringify(res, null, 2) : human(res));
    return 0;
  } finally {
    client.close();
  }
}

async function main(argv: string[]): Promise<number> {
  const p = parseArgs(argv);
  const json = p.flags.has('json');
  const cmd = p.positional[0];
  if (p.flags.has('version') || cmd === 'version') {
    out(json ? JSON.stringify({ version: VERSION }) : VERSION);
    return 0;
  }
  if (!cmd || cmd === 'help' || (p.flags.has('help') && p.rest.length === 0)) {
    out(HELP);
    return cmd || p.flags.has('help') ? 0 : EXIT.USAGE;
  }
  try {
    switch (cmd) {
      case 'exec':
      case 'sudo':
        return await cmdRun(cmd, p, json);
      case 'batch':
        return await cmdBatch(p, json);
      case 'write':
        return await cmdWrite(p, json);
      case 'requests':
        return await cmdRequests(p, json);
      case 'hosts':
        return await cmdHosts(p, json);
      case 'permissions':
        return await cmdPermissions(p, json);
      case 'audit':
        return await cmdAudit(p, json);
      case 'doctor':
        return await cmdDoctor(json);
      case 'daemon':
        return await cmdDaemon(p, json);
      case 'init':
        return await cmdInit(p, json);
      case 'setup':
        return await cmdSetup(p, json);
      case 'mcp':
        await runMcp();
        await new Promise(() => {});
        return 0;
      case 'ui': {
        const view = p.positional[1] ?? 'requests';
        return await simple<{ opened: boolean; detail: string }>('ui.open', { view }, json, (r) => (r.opened ? 'Opened the Sufox desktop app.' : `The desktop app could not be opened: ${r.detail}`));
      }
      case 'lock':
        return await simple<BrokerStatus>(
          'broker.lock',
          p.positional[1] ? { reason: p.positional.slice(1).join(' ') } : {},
          json,
          () => 'Sufox is locked. Waiting requests were denied. Unlock it in the desktop app.',
        );
      case 'panic':
        return await simple<{ deniedPending: number; revokedPermissions: number; stopRequested: { host: string; command: string }[] }>('broker.panic', {}, json, (r) =>
          [
            `Sufox is locked. Denied ${r.deniedPending} waiting request(s), revoked ${r.revokedPermissions} permission(s).`,
            ...r.stopRequested.map((s) => `Asked ${s.host} to stop: ${s.command} (check the server: a stop is not always confirmed)`),
            'What already ran is not undone. Unlock in the desktop app.',
          ].join('\n'),
        );
      default:
        err(`sufox: unknown command "${visible(cmd)}". Try: sufox --help`);
        return EXIT.USAGE;
    }
  } catch (e) {
    const body = e instanceof SufoxError ? e.toBody() : { code: 'INTERNAL' as const, message: 'internal error' };
    if (json) out(JSON.stringify({ ok: false, error: body }, null, 2));
    else err(`sufox: ${body.code}: ${body.message}`);
    return exitCodeFor(body.code);
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    () => process.exit(EXIT.INTERNAL),
  );
}
