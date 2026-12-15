/** `sufox doctor`: what works here, what does not, and what that means for security. No secrets involved. */
import { readFileSync, statSync } from 'node:fs';
import type { Broker } from '@sufox/core';
import { noNewPrivileges } from '@sufox/executor';
import { autostartState, findUiBinary, isRootOwnedExecutable, type OsAuth, type SufoxPaths, systemBinary } from '@sufox/platform';
import { VERSION } from '@sufox/shared';

export interface DoctorItem {
  id: string;
  status: 'ok' | 'warn' | 'fail' | 'info';
  title: string;
  detail: string;
}

export interface DoctorReport {
  version: string;
  ok: boolean;
  items: DoctorItem[];
}

async function version(bin: string, args: string[]): Promise<string> {
  try {
    const proc = Bun.spawn([bin, ...args], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } });
    const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    return (out + err).split('\n')[0]?.trim() ?? '';
  } catch {
    return '';
  }
}

export interface DoctorDeps {
  broker: Broker;
  paths: SufoxPaths;
  osAuth: OsAuth;
  authSock: string | undefined;
  /** Agents get the same checks without local paths. */
  forAgent: boolean;
}

export async function runDoctor(d: DoctorDeps): Promise<DoctorReport> {
  const items: DoctorItem[] = [];
  const add = (id: string, status: DoctorItem['status'], title: string, detail: string) => items.push({ id, status, title, detail });
  const status = d.broker.status();

  if (process.platform === 'linux') add('platform', 'ok', 'Platform', `Linux ${process.arch}: supported`);
  else add('platform', 'fail', 'Platform', `${process.platform} is not supported in this release: peer identity, process hardening and OS confirmation are implemented for Linux only`);

  const ssh = systemBinary('ssh');
  if (ssh) add('ssh', 'ok', 'OpenSSH client', `${d.forAgent ? 'system ssh' : ssh} (${await version(ssh, ['-V'])})`);
  else add('ssh', 'fail', 'OpenSSH client', 'no root-owned ssh in the system directories; Sufox does not take ssh from PATH');
  for (const tool of ['ssh-keyscan', 'ssh-keygen']) {
    if (!systemBinary(tool)) add(tool, 'fail', tool, 'not found in the system directories; hosts cannot be verified');
  }

  try {
    const st = statSync(d.paths.runtimeDir);
    const mine = typeof process.getuid === 'function' && st.uid === process.getuid();
    if (mine && (st.mode & 0o077) === 0) add('runtime', 'ok', 'Local sockets', 'private to this user (directory 0700, sockets 0600)');
    else add('runtime', 'fail', 'Local sockets', 'the runtime directory is reachable by other users');
  } catch {
    add('runtime', 'fail', 'Local sockets', 'the runtime directory is missing');
  }

  if (status.hardening.peerCredentials) add('peer', 'ok', 'Client identity', 'peer process is read from the kernel (SO_PEERCRED). Shown as "observed", never as proof of which agent is asking');
  else add('peer', 'warn', 'Client identity', 'peer credentials are not available: every client is shown as unverified');

  if (status.hardening.nonDumpable) add('dumpable', 'ok', 'Broker memory', 'non-dumpable: other processes of this user cannot attach to the broker or read its memory through /proc');
  else add('dumpable', 'warn', 'Broker memory', 'the broker process could not be made non-dumpable; same-user processes may read its memory');
  try {
    const scope = readFileSync('/proc/sys/kernel/yama/ptrace_scope', 'utf8').trim();
    if (scope === '0') add('ptrace', 'info', 'ptrace scope', 'kernel.yama.ptrace_scope=0: same-user processes can debug each other in general (the broker opts out for itself)');
    else add('ptrace', 'ok', 'ptrace scope', `kernel.yama.ptrace_scope=${scope}`);
  } catch {
    add('ptrace', 'info', 'ptrace scope', 'Yama is not available on this kernel');
  }

  const settings = d.broker.getSettings();
  for (const v of await d.broker.vaultStatuses()) {
    const managed = settings.managedVault === v.id;
    if (!v.available) add(`vault.${v.id}`, managed ? 'fail' : 'info', v.label, v.detail ?? 'not available');
    else if (!v.configured) add(`vault.${v.id}`, managed ? 'fail' : 'info', v.label, 'not set up');
    else if (v.locked) add(`vault.${v.id}`, managed ? 'warn' : 'info', v.label, `locked${v.detail ? `: ${v.detail}` : ''}. ${v.protection}`);
    else add(`vault.${v.id}`, v.id === 'keychain' ? 'warn' : 'ok', v.label, `${v.detail ? `${v.detail}. ` : ''}${v.protection}`);
  }

  if (await d.osAuth.available()) add('osauth', 'ok', 'OS confirmation', 'polkit action is installed: approvals can require your password or fingerprint');
  else
    add(
      'osauth',
      settings.osAuth === 'never' ? 'info' : 'fail',
      'OS confirmation',
      `the polkit action science.sufox.approve is not installed${settings.osAuth === 'never' ? '' : ', but the settings require it: affected approvals are refused'} (see packaging/linux)`,
    );

  const ui = findUiBinary();
  if (status.uiConnected) add('ui', 'ok', 'Desktop app', 'connected');
  else if (ui) add('ui', 'info', 'Desktop app', 'installed, not running: it starts when a request needs approval');
  else add('ui', 'fail', 'Desktop app', 'sufox-desktop was not found next to the broker; nobody can approve requests');
  if (ui && !d.forAgent && !isRootOwnedExecutable(ui)) add('ui.owner', 'info', 'Desktop app binary', `${ui} is owned by your user: any process of your user could replace it`);

  if (status.insecureDevMode) add('devmode', 'fail', 'Development mode', 'SUFOX_TRUSTED_UI is set: the admin channel accepts development binaries. Not for real secrets');

  const auto = await autostartState();
  add(
    'autostart',
    auto.installed ? 'ok' : 'info',
    'Autostart',
    auto.installed ? `systemd user unit installed${auto.active ? ' and active' : ''}` : 'not installed (`sufox init` installs a systemd user unit)',
  );

  if (d.broker.hosts.list().some((h) => h.kind === 'local')) {
    const nnp = noNewPrivileges();
    add(
      'local',
      nnp ? 'fail' : 'ok',
      'This computer',
      nnp
        ? 'the broker runs with "no new privileges" (an old service set it, or a sandboxed program started the broker), so sudo here cannot work. Run `sufox daemon stop`, then `sufox init` (it rewrites the service and starts the broker again)'
        : 'sudo can be used from the broker; each call asks for the password and leaves nothing cached',
    );
  }

  const arx = d.broker.arxSyncView();
  if (arx.enabled && arx.ready) {
    const problems = arx.notes.filter((n) => n.tone !== 'info').length;
    add(
      'arx-sync',
      arx.error ? 'warn' : 'info',
      'Servers from Arx',
      arx.error
        ? `the last sync failed: ${arx.error}`
        : `${arx.servers} server item(s) in Arx${arx.at ? `, synced ${arx.at}` : ', not synced yet'}${problems ? `; ${problems} need attention in the Servers view` : ''}`,
    );
  }

  add(
    'agent',
    d.authSock ? 'ok' : 'info',
    'SSH agent',
    d.authSock ? 'the broker has an ssh-agent socket for key login' : 'no ssh-agent socket: hosts need key files without a passphrase, or a dedicated Sufox key',
  );

  const audit = d.broker.adminAuditVerify();
  if (audit.ok) add('audit', 'ok', 'Audit log', `${audit.events} events, hash chain intact (tamper-evident, not tamper-proof)`);
  else add('audit', 'fail', 'Audit log', `the hash chain is broken at event ${audit.brokenAt}: the log was modified outside Sufox`);

  const hosts = await d.broker.adminListHosts();
  const broken = hosts.filter((h) => h.bound === false);
  const problems = hosts.filter((h) => (h.probe?.problems.length ?? 0) > 0);
  if (hosts.length === 0) add('hosts', 'info', 'Hosts', 'none registered yet');
  else {
    add(
      'hosts',
      broken.length ? 'fail' : problems.length ? 'warn' : 'ok',
      'Hosts',
      `${hosts.length} registered` +
        (broken.length ? `; changed since verification: ${broken.map((h) => h.alias).join(', ')}` : '') +
        (problems.length ? `; not usable for sudo: ${problems.map((h) => h.alias).join(', ')}` : ''),
    );
  }
  if (status.locked) add('locked', 'warn', 'Lock', `Sufox is locked (${status.lockReason ?? 'locked'}); unlock it in the desktop app`);

  return { version: VERSION, ok: !items.some((i) => i.status === 'fail'), items };
}
