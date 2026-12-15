/** Desktop integration of the broker: finding and starting the trusted UI, notifications, autostart. */
import { existsSync, mkdirSync, readFileSync, readlinkSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { cleanEnv, systemBinary } from './binaries.ts';

export const UI_BINARY = 'sufox-desktop';

/** Where a trusted copy of the UI may be installed, most specific first. */
export function trustedUiCandidates(selfExe: string = process.execPath): string[] {
  const dirs = [dirname(selfExe), '/usr/bin', '/usr/local/bin', '/usr/lib/sufox', '/opt/sufox'];
  return [...new Set(dirs.map((d) => join(d, UI_BINARY)))];
}

export function findUiBinary(selfExe: string = process.execPath): string | null {
  return trustedUiCandidates(selfExe).find((p) => existsSync(p)) ?? null;
}

/** The executable a process is running, as the kernel reports it. `null` if unknown or replaced on disk. */
export function exeOf(pid: number): string | null {
  try {
    const exe = readlinkSync(`/proc/${pid}/exe`);
    return exe.endsWith(' (deleted)') ? null : exe;
  } catch {
    return null;
  }
}

/** Environment variables that load foreign code into a GTK/WebKit process or open it to remote control. */
const INJECTION_VARS = [
  'LD_PRELOAD',
  'LD_AUDIT',
  'LD_LIBRARY_PATH',
  'GTK_MODULES',
  'GTK_PATH',
  'GTK3_MODULES',
  'GIO_EXTRA_MODULES',
  'WEBKIT_INSPECTOR_SERVER',
  'WEBKIT_INSPECTOR_HTTP_SERVER',
  'GTK_DEBUG',
];

/** Names of injection variables in a process's environment; `null` when the environment is not readable. */
export function injectionVarsOf(pid: number): string[] | null {
  try {
    const env = readFileSync(`/proc/${pid}/environ`, 'utf8').split('\0');
    return INJECTION_VARS.filter((v) => env.some((e) => e.startsWith(`${v}=`) && e.length > v.length + 1));
  } catch {
    return null;
  }
}

export interface UiLaunch {
  binary: string;
  args?: string[];
}

/** Starts the UI detached from the broker, with a clean environment plus what a GUI needs to reach the session. */
export function launchUi(l: UiLaunch): number | null {
  const pass: Record<string, string | undefined> = {};
  for (const k of ['DISPLAY', 'WAYLAND_DISPLAY', 'XDG_RUNTIME_DIR', 'XDG_SESSION_TYPE', 'XDG_CURRENT_DESKTOP', 'DBUS_SESSION_BUS_ADDRESS', 'XAUTHORITY', 'LANG', 'SUFOX_HOME', 'XDG_DATA_DIRS']) {
    pass[k] = process.env[k];
  }
  try {
    const proc = Bun.spawn([l.binary, ...(l.args ?? [])], { stdin: 'ignore', stdout: 'ignore', stderr: 'ignore', env: { ...cleanEnv(pass), LANG: process.env.LANG ?? 'C.UTF-8' } });
    proc.unref();
    return proc.pid;
  } catch {
    return null;
  }
}

/** How long an approval notification stays on screen; the request itself keeps waiting in the app. */
export const NOTIFY_EXPIRE_MS = 30_000;

/** The id of the notification on screen, so the next one replaces it and a decision can close it. */
let shownId: number | null = null;

function notifyEnv(): Record<string, string> {
  return cleanEnv({
    DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS,
    XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR,
    DISPLAY: process.env.DISPLAY,
    WAYLAND_DISPLAY: process.env.WAYLAND_DISPLAY,
  });
}

/**
 * Best-effort desktop notification. Carries no command text: notifications are visible on lock screens.
 * Normal urgency with a timeout (critical ones never expire on KDE and GNOME), transient so it stays out of the
 * notification history, and it replaces the previous Sufox notification instead of stacking another.
 */
export function notify(summary: string, body: string): void {
  const bin = systemBinary('notify-send');
  if (!bin) return;
  try {
    const args = [bin, '--app-name=Sufox', '--icon=dialog-password', '--urgency=normal', `--expire-time=${NOTIFY_EXPIRE_MS}`, '--transient', '--print-id'];
    if (shownId !== null) args.push(`--replace-id=${shownId}`);
    const proc = Bun.spawn([...args, '--', summary, body], { stdin: 'ignore', stdout: 'pipe', stderr: 'ignore', env: notifyEnv() });
    proc.unref();
    void new Response(proc.stdout)
      .text()
      .then((text) => {
        const id = Number.parseInt(text.trim(), 10);
        if (Number.isSafeInteger(id) && id > 0) shownId = id;
      })
      .catch(() => {});
  } catch {
    // no notification service: the request still waits in the UI
  }
}

/** Takes the Sufox notification off the screen, if one is shown: nothing is waiting any more. */
export function closeNotification(): void {
  const id = shownId;
  shownId = null;
  if (id === null) return;
  const bin = systemBinary('gdbus');
  if (!bin) return;
  try {
    const args = ['call', '--session', '--dest', 'org.freedesktop.Notifications', '--object-path', '/org/freedesktop/Notifications'];
    const proc = Bun.spawn([bin, ...args, '--method', 'org.freedesktop.Notifications.CloseNotification', String(id)], {
      stdin: 'ignore',
      stdout: 'ignore',
      stderr: 'ignore',
      env: notifyEnv(),
    });
    proc.unref();
  } catch {
    // it expires by itself
  }
}

const UNIT_NAME = 'sufox.service';

export function systemdUnitPath(): string {
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'systemd', 'user', UNIT_NAME);
}

export function systemdUnit(exe: string, args: string[]): string {
  const quote = (s: string) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `"${s.replace(/(["\\])/g, '\\$1')}"`);
  return `[Unit]
Description=Sufox broker (human-approved privileged access for AI agents)
Documentation=https://github.com/sufox/sufox
After=graphical-session.target

[Service]
Type=simple
ExecStart=${[exe, ...args].map(quote).join(' ')}
Restart=on-failure
RestartSec=2
# Nothing here is a boundary against other processes of the same user; see docs/security.md.
# No NoNewPrivileges, and none of the seccomp-based options (LockPersonality, RestrictSUIDSGID, ...): in a
# user service they turn no_new_privs on, and then sudo on this computer (a "local" host) cannot work.
UMask=0077

[Install]
WantedBy=default.target
`;
}

async function systemctl(args: string[]): Promise<{ code: number; out: string }> {
  const bin = systemBinary('systemctl');
  if (!bin) return { code: 127, out: 'systemctl not found' };
  const proc = Bun.spawn([bin, '--user', ...args], {
    stdin: 'ignore',
    stdout: 'pipe',
    stderr: 'pipe',
    env: cleanEnv({ XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS }),
  });
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { code, out: (out + err).trim() };
}

export async function installAutostart(exe: string, args: string[]): Promise<{ ok: boolean; path: string; detail: string }> {
  const path = systemdUnitPath();
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, systemdUnit(exe, args), { mode: 0o644 });
  const reload = await systemctl(['daemon-reload']);
  if (reload.code !== 0) return { ok: false, path, detail: reload.out };
  const enable = await systemctl(['enable', '--now', UNIT_NAME]);
  return { ok: enable.code === 0, path, detail: enable.out };
}

export async function removeAutostart(): Promise<void> {
  await systemctl(['disable', '--now', UNIT_NAME]);
  rmSync(systemdUnitPath(), { force: true });
  await systemctl(['daemon-reload']);
}

export async function autostartState(): Promise<{ installed: boolean; active: boolean }> {
  const installed = existsSync(systemdUnitPath());
  if (!installed) return { installed, active: false };
  const res = await systemctl(['is-active', UNIT_NAME]);
  return { installed, active: res.out.split('\n')[0] === 'active' };
}
