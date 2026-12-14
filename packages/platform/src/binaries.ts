/**
 * System binaries the broker runs are taken from fixed system locations, never from PATH: a process that
 * can put a directory in front of PATH must not be able to hand the broker its own `ssh`.
 */
import { statSync } from 'node:fs';

const SYSTEM_DIRS = ['/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin', '/opt/homebrew/bin'];

const cache = new Map<string, string | null>();

export function isRootOwnedExecutable(path: string): boolean {
  try {
    const st = statSync(path);
    if (!st.isFile()) return false;
    if ((st.mode & 0o111) === 0) return false;
    // Writable by the group or by everybody: anyone in that set could replace it.
    if ((st.mode & 0o022) !== 0) return false;
    return st.uid === 0;
  } catch {
    return false;
  }
}

/** Absolute path of a system tool, or `null` when no root-owned copy exists in a system directory. */
export function systemBinary(name: string): string | null {
  if (!/^[a-z0-9._-]+$/i.test(name)) return null;
  const hit = cache.get(name);
  if (hit !== undefined) return hit;
  for (const dir of SYSTEM_DIRS) {
    const path = `${dir}/${name}`;
    if (isRootOwnedExecutable(path)) {
      cache.set(name, path);
      return path;
    }
  }
  cache.set(name, null);
  return null;
}

/** Environment for child processes: nothing inherited that could redirect or instrument them. */
export function cleanEnv(extra: Record<string, string | undefined> = {}): Record<string, string> {
  const env: Record<string, string> = {
    PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
    LANG: 'C',
    LC_ALL: 'C',
  };
  for (const key of ['HOME', 'USER', 'LOGNAME']) {
    const v = process.env[key];
    if (v) env[key] = v;
  }
  for (const [k, v] of Object.entries(extra)) if (v !== undefined) env[k] = v;
  return env;
}
