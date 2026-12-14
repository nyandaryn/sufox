/** Locations of Sufox state. Everything is private to the user: directories 0700, files 0600. */
import { chmodSync, mkdirSync, statSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { join } from 'node:path';

export interface SufoxPaths {
  /** Database, encrypted vault file, dedicated keys. */
  dataDir: string;
  /** Sockets and per-execution scratch files. Must not survive a reboot. */
  runtimeDir: string;
  configDir: string;
  db: string;
  vaultFile: string;
  agentSocket: string;
  adminSocket: string;
  keysDir: string;
}

export function resolvePaths(env: Record<string, string | undefined> = process.env): SufoxPaths {
  const home = env.SUFOX_HOME;
  const dataDir = home ? join(home, 'data') : join(env.XDG_DATA_HOME || join(homedir(), '.local/share'), 'sufox');
  const configDir = home ? join(home, 'config') : join(env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'sufox');
  const runtimeBase = env.XDG_RUNTIME_DIR || join('/tmp', `sufox-${userInfo().uid}`);
  const runtimeDir = home ? join(home, 'run') : join(runtimeBase, 'sufox');
  return {
    dataDir,
    runtimeDir,
    configDir,
    db: join(dataDir, 'sufox.db'),
    vaultFile: join(dataDir, 'vault.json'),
    agentSocket: join(runtimeDir, 'agent.sock'),
    adminSocket: join(runtimeDir, 'admin.sock'),
    keysDir: join(dataDir, 'keys'),
  };
}

/** Creates a directory that only the owner can enter, and refuses one that somebody else owns. */
export function ensurePrivateDir(path: string): void {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const st = statSync(path);
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`${path} is owned by another user`);
  }
  if ((st.mode & 0o077) !== 0) chmodSync(path, 0o700);
}
