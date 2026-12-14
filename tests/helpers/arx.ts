/**
 * A throwaway Arx server and account for integration tests. The server is built from an optional
 * Arx checkout, run from source against an empty temporary data directory; nothing in that checkout or in
 * any real vault is touched.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { arxHkdf, arxMasterKey } from '@sufox/vault';

export const ARX_REPO = process.env.SUFOX_ARX_REPO ?? '';

export function arxAvailable(): boolean {
  return ARX_REPO !== '' && existsSync(join(ARX_REPO, 'apps', 'server', 'src', 'index.ts')) && existsSync(join(ARX_REPO, 'node_modules'));
}

const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');

async function encString(keyRaw: Uint8Array, plain: Uint8Array, aad: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(keyRaw), { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) }, key, new Uint8Array(plain));
  return `1.${b64url(iv)}.${b64url(new Uint8Array(ct))}`;
}

export interface ArxTestServer {
  url: string;
  stop(): void;
  /** Registers an account the way an Arx client does and returns helpers to fill its vault. */
  createAccount(email: string, masterPassword: string): Promise<ArxTestAccount>;
}

export interface ArxTestAccount {
  email: string;
  userId: string;
  token: string;
  putItem(item: Record<string, unknown>, id?: string): Promise<string>;
  updateItem(id: string, item: Record<string, unknown>): Promise<void>;
  deleteItem(id: string): Promise<void>;
}

export async function startArxServer(): Promise<ArxTestServer> {
  const dir = mkdtempSync(join(tmpdir(), 'sufox-arx-'));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const proc = Bun.spawn(['bun', 'apps/server/src/index.ts'], {
    cwd: ARX_REPO,
    env: { ...process.env, ARX_PORT: String(port), ARX_HOST: '127.0.0.1', ARX_DATA_DIR: dir, ARX_SIGNUP: 'open', ARX_WEB_DIR: '', NODE_ENV: 'test' },
    stdout: 'ignore',
    stderr: 'ignore',
  });
  const url = `http://127.0.0.1:${port}`;
  let up = false;
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`${url}/api/health`);
      if (r.ok) {
        up = true;
        break;
      }
    } catch {
      // not yet
    }
    await Bun.sleep(100);
  }
  if (!up) {
    proc.kill();
    rmSync(dir, { recursive: true, force: true });
    throw new Error('Arx server did not start');
  }
  const call = async (method: string, path: string, body?: unknown, token?: string) => {
    const res = await fetch(`${url}${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json = (await res.json()) as Record<string, unknown>;
    if (!res.ok) throw new Error(`arx ${path}: ${res.status} ${JSON.stringify(json)}`);
    return json;
  };
  return {
    url,
    stop() {
      proc.kill();
      rmSync(dir, { recursive: true, force: true });
    },
    async createAccount(email, masterPassword) {
      const kdf = { type: 'argon2id' as const, iterations: 2, memoryKiB: 32 * 1024, parallelism: 1 };
      const salt = randomBytes(16);
      const masterKey = await arxMasterKey(masterPassword, salt, kdf);
      const userKey = randomBytes(32);
      const reg = await call('POST', '/api/auth/register', {
        email,
        authKey: b64url(arxHkdf(masterKey, 'arx/v1/auth')),
        kdf,
        salt: b64url(salt),
        protectedUserKey: await encString(arxHkdf(masterKey, 'arx/v1/wrap'), userKey, 'arx/v1/user-key'),
        device: { name: 'sufox-test', type: 'cli' },
      });
      const token = reg.token as string;
      const userId = (reg.account as { id: string }).id;
      const revisions = new Map<string, number>();
      const enc = (id: string, item: Record<string, unknown>) => encString(userKey, new TextEncoder().encode(JSON.stringify(item)), `arx/v1/item/${userId}/${id}`);
      return {
        email,
        userId,
        token,
        async putItem(item, id = crypto.randomUUID()) {
          const res = await call('PUT', `/api/items/${id}`, { data: await enc(id, item), baseRevision: null }, token);
          revisions.set(id, (res.item as { revision: number }).revision);
          return id;
        },
        async updateItem(id, item) {
          const res = await call('PUT', `/api/items/${id}`, { data: await enc(id, item), baseRevision: revisions.get(id) }, token);
          revisions.set(id, (res.item as { revision: number }).revision);
        },
        async deleteItem(id) {
          await call('DELETE', `/api/items/${id}?baseRevision=${revisions.get(id)}`, undefined, token);
        },
      };
    },
  };
}

export function loginItem(name: string, username: string, password: string, extra: Record<string, unknown> = {}) {
  const now = new Date().toISOString();
  return {
    type: 'login',
    name,
    notes: '',
    favorite: false,
    folderId: null,
    fields: [],
    createdAt: now,
    updatedAt: now,
    trashedAt: null,
    login: { username, password, uris: [{ uri: `ssh://${name}` }], totp: '', passkeys: [] },
    passwordHistory: [],
    ...extra,
  };
}

/** An Arx 0.4 "server" item: address, account and its password. */
export function serverItem(name: string, server: { host: string; port?: number; username: string; password: string }, extra: Record<string, unknown> = {}) {
  const now = new Date().toISOString();
  return {
    type: 'server',
    name,
    notes: '',
    favorite: false,
    folderId: null,
    fields: [],
    createdAt: now,
    updatedAt: now,
    trashedAt: null,
    server: { host: server.host, port: server.port ?? 22, username: server.username, password: server.password, sshKeyId: null },
    passwordHistory: [],
    ...extra,
  };
}
