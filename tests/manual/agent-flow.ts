/**
 * A real agent, end to end: Claude Code or Codex, started non-interactively, uses the Sufox MCP server to
 * run one sudo command on a throwaway container. A stand-in for the person approves every request and
 * records how the broker identified the client.
 *
 *   bun tests/manual/agent-flow.ts claude
 *   bun tests/manual/agent-flow.ts codex
 *
 * Not part of `bun test`: it needs the agent CLI, its login, and spends a few of its tokens.
 * SUFOX_AGENT_MODEL=<name> picks the agent's model for this run instead of the one in its configuration.
 * Needs dist/sufox (bun tools/build.ts sufox).
 */
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startTestDaemon } from '../helpers/daemon.ts';
import { startTarget } from '../helpers/target.ts';

const agent = process.argv[2];
if (agent !== 'claude' && agent !== 'codex') throw new Error('usage: agent-flow.ts claude|codex');
const sufox = join(import.meta.dir, '..', '..', 'dist', 'sufox');
if (!existsSync(sufox)) throw new Error('build dist/sufox first');

const t = await startTarget('debian');
const d = await startTestDaemon({});
const admin = await d.admin();
const work = mkdtempSync(join(tmpdir(), 'sufox-agent-'));
let code = 1;
try {
  const host = await admin.call<{ id: string }>('hosts.register', {
    alias: 'web-1',
    environment: 'staging',
    hostname: '127.0.0.1',
    port: t.port,
    sshUser: 'deploy',
    identityFiles: [t.keyFile],
    identityAgent: 'none',
    hostKeys: t.target.hostKeys,
  });
  await admin.call('credentials.set', { hostId: host.id, provider: 'keychain', secret: t.password });

  type Pending = {
    requestId: string;
    specDigest: string;
    status: string;
    display: string;
    reason: string | null;
    session: { identity: { status: string; displayName: string; claimedName: string | null; clientKind: string } };
  };
  const seen: { command: string; reason: string | null; identity: string; name: string; claimed: string | null; kind: string }[] = [];
  let stop = false;
  const approver = (async () => {
    while (!stop) {
      for (const p of await admin.call<Pending[]>('requests.list', { status: 'pending' })) {
        if (p.status !== 'pending_approval') continue;
        seen.push({
          command: p.display,
          reason: p.reason,
          identity: p.session.identity.status,
          name: p.session.identity.displayName,
          claimed: p.session.identity.claimedName,
          kind: p.session.identity.clientKind,
        });
        await admin.call('requests.approve', { id: p.requestId, specDigest: p.specDigest }).catch(() => {});
      }
      await Bun.sleep(200);
    }
  })();

  const prompt =
    'Use the sufox MCP tools. First list the hosts. Then run the command `id -u` with sudo on the host named web-1 (reason: "integration test"). Reply with only the stdout of that command.';
  const env = { ...process.env, SUFOX_HOME: d.home };
  let argv: string[];
  if (agent === 'claude') {
    const cfg = join(work, 'mcp.json');
    writeFileSync(cfg, JSON.stringify({ mcpServers: { sufox: { command: sufox, args: ['mcp'], env: { SUFOX_HOME: d.home } } } }));
    argv = [
      'claude',
      '-p',
      prompt,
      ...(process.env.SUFOX_AGENT_MODEL ? ['--model', process.env.SUFOX_AGENT_MODEL] : []),
      '--mcp-config',
      cfg,
      '--strict-mcp-config',
      '--allowedTools',
      'mcp__sufox__list_hosts',
      'mcp__sufox__sudo_exec',
      'mcp__sufox__request_status',
    ];
  } else {
    argv = [
      'codex',
      'exec',
      ...(process.env.SUFOX_AGENT_MODEL ? ['-m', process.env.SUFOX_AGENT_MODEL] : []),
      '--skip-git-repo-check',
      '-C',
      work,
      '-c',
      `mcp_servers.sufox.command=${JSON.stringify(sufox)}`,
      '-c',
      'mcp_servers.sufox.args=["mcp"]',
      '-c',
      // `codex exec` cannot ask its own "allow this MCP tool?" question; Sufox's approval is the one under test
      'mcp_servers.sufox.default_tools_approval_mode="approve"',
      '-c',
      `mcp_servers.sufox.env={SUFOX_HOME=${JSON.stringify(d.home)}}`,
      prompt,
    ];
  }
  const proc = Bun.spawn(argv, { cwd: work, env, stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
  const timer = setTimeout(() => proc.kill(), 240_000);
  const [out, err, exit] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  clearTimeout(timer);
  stop = true;
  await approver;

  const history = await admin.call<{ status: string; display: string; exitCode?: number | null }[]>('requests.list', { status: 'history' });
  const head = t.password.split(' ')[0] as string;
  const leaked = (out + err).includes(head);
  console.log(
    JSON.stringify(
      {
        agent,
        exit,
        requests: seen,
        outcomes: history.map((h) => ({ command: h.display, status: h.status, exitCode: h.exitCode ?? null })),
        agentReply: out.trim().slice(-300),
        passwordInAgentOutput: leaked,
      },
      null,
      2,
    ),
  );
  if (exit !== 0) console.error(err.trim().slice(-600));
  code = exit === 0 && history.some((h) => h.status === 'succeeded') && !leaked ? 0 : 1;
} finally {
  await d.stop();
  t.stop();
  rmSync(work, { recursive: true, force: true });
}
process.exit(code);
