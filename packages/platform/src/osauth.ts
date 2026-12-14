/**
 * Confirmation of presence by the operating system (spec §11.3, V1.2), Linux: polkit.
 *
 * `pkcheck` asks the session's polkit agent to authenticate the user (password, or fingerprint where PAM
 * is set up for it). The dialog belongs to the desktop, not to Sufox or its UI, and the answer comes from
 * polkitd. It needs the action `science.sufox.approve` to be installed by an administrator
 * (packaging/linux/science.sufox.policy); without it this reports "unavailable" and the broker fails
 * closed for decisions that require it.
 */

import { cleanEnv, systemBinary } from './binaries.ts';
import { readProc } from './proc.ts';

export const POLKIT_ACTION = 'science.sufox.approve';

export interface OsAuth {
  available(): Promise<boolean>;
  verify(message: string, subjectPid: number | null): Promise<'ok' | 'denied' | 'unavailable'>;
}

async function run(argv: string[], timeoutMs: number): Promise<{ code: number; stderr: string }> {
  const proc = Bun.spawn(argv, {
    stdin: 'ignore',
    stdout: 'ignore',
    stderr: 'pipe',
    env: cleanEnv({ DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS, XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR }),
  });
  const timer = setTimeout(() => proc.kill('SIGKILL'), timeoutMs);
  const [stderr, code] = await Promise.all([new Response(proc.stderr).text(), proc.exited]);
  clearTimeout(timer);
  return { code, stderr };
}

export function polkitOsAuth(): OsAuth {
  const pkcheck = systemBinary('pkcheck');
  const pkaction = systemBinary('pkaction');
  return {
    async available() {
      if (process.platform !== 'linux' || !pkcheck || !pkaction) return false;
      try {
        return (await run([pkaction, '--action-id', POLKIT_ACTION], 5000)).code === 0;
      } catch {
        return false;
      }
    },
    async verify(_message, subjectPid) {
      if (!pkcheck || !(await this.available())) return 'unavailable';
      // The subject is a process of the graphical session (the UI when known), named with its start time
      // so a recycled pid cannot stand in for it.
      const subject = readProc(subjectPid ?? process.pid) ?? readProc(process.pid);
      if (!subject || typeof process.getuid !== 'function') return 'unavailable';
      const uid = process.getuid();
      try {
        const res = await run([pkcheck, '--action-id', POLKIT_ACTION, '--process', `${subject.pid},${subject.startTime},${uid}`, '--allow-user-interaction'], 120_000);
        if (res.code === 0) return 'ok';
        // 1: not authorized; 2: needs interaction but no agent; 3: dismissed.
        if (res.code === 2 || /No session for|not registered|Error/.test(res.stderr)) return res.code === 2 ? 'unavailable' : 'denied';
        return 'denied';
      } catch {
        return 'unavailable';
      }
    },
  };
}
