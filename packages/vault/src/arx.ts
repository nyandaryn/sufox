/**
 * Arx as a source of credentials (spec §5.2, V1.3).
 *
 * Arx is a zero-knowledge password manager: its server stores ciphertext only. Sufox acts as one more
 * Arx client of type `cli`, read-only. The user signs in with the master password in the trusted UI; the
 * broker keeps the session token and the vault key in memory, fetches the encrypted items and decrypts
 * the one a host is linked to at the moment a request has been approved. Nothing is written to Arx and
 * nothing from Arx is written to disk. Locking signs the session out and drops the key.
 *
 * Protocol and key hierarchy follow Arx's docs/API.md and docs/CRYPTO.md:
 *   masterKey = Argon2id(NFC(password), salt, kdf)
 *   authKey   = HKDF-SHA256(masterKey, info "arx/v1/auth")  -> sent to the server
 *   wrapKey   = HKDF-SHA256(masterKey, info "arx/v1/wrap")  -> unwraps the user key (AAD "arx/v1/user-key")
 *   item      = AES-256-GCM(userKey, AAD "arx/v1/item/<userId>/<itemId>")
 */
import { argon2, hkdfSync } from 'node:crypto';
import { hostname } from 'node:os';
import { SufoxError, type VaultStatusView } from '@sufox/shared';
import type { VaultProvider } from './provider.ts';

export interface ArxConfig {
  serverUrl: string;
  email: string;
}

export interface ArxItemSummary {
  id: string;
  type: string;
  name: string;
  username: string;
  uris: string[];
  hasPassword: boolean;
  /** Names of custom fields that hold a value; a host may be linked to one instead of the password. */
  fields: string[];
}

/**
 * A "server" item as Sufox keeps it in step: where the server is and which account the password belongs
 * to. No password: only whether there is one.
 */
export interface ArxServerItem {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  hasPassword: boolean;
  /** Public host keys the owner keeps in the item (custom field "host key"): `{type, key}` in OpenSSH form. */
  hostKeys: { type: string; key: string }[];
  /** `SHA256:` fingerprints from the same field, for when the owner keeps only the fingerprint. */
  hostKeyFingerprints: string[];
  /** Custom field "environment", as written; checked by the caller. */
  environment: string | null;
}

export interface ArxServerList {
  servers: ArxServerItem[];
  /** Ids of server items in the trash. */
  trashed: string[];
  /** Ids of items that could not be decrypted or parsed: neither present nor known to be gone. */
  unreadable: string[];
  /** Server items that were read but lack what Sufox needs, and why: shown to the owner. */
  skipped: { id: string; name: string; why: string }[];
  /** How many live items of each other type there are (login, note, ssh, ...): no names, no contents. */
  otherTypes: Record<string, number>;
  /** Items that could not be decrypted at all. */
  undecryptable: number;
}

const HOST_KEY_FIELDS = new Set(['host key', 'host keys', 'hostkey', 'hostkeys', 'ssh host key', 'ssh host keys', 'host fingerprint', 'fingerprint', 'known_hosts']);
const ENVIRONMENT_FIELDS = new Set(['environment', 'env']);
const KEY_TYPE = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$/;

/** Reads host keys out of free text: `known_hosts` lines, `.pub` lines or bare `SHA256:` fingerprints. */
export function parseHostKeyText(text: string): { keys: { type: string; key: string }[]; fingerprints: string[] } {
  const keys: { type: string; key: string }[] = [];
  const fingerprints: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const tokens = line.trim().split(/\s+/).filter(Boolean);
    if (tokens[0]?.startsWith('#')) continue;
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i] as string;
      const fp = /^SHA256:([A-Za-z0-9+/]{43})=?$/.exec(t);
      if (fp) {
        fingerprints.push(`SHA256:${fp[1]}`);
        continue;
      }
      const next = tokens[i + 1];
      if (KEY_TYPE.test(t) && next && /^AAAA[A-Za-z0-9+/]+=*$/.test(next) && next.length <= 8192) {
        keys.push({ type: t, key: next });
        i++;
      }
    }
  }
  const uniq = <T>(xs: T[], k: (x: T) => string) => [...new Map(xs.map((x) => [k(x), x])).values()];
  return { keys: uniq(keys, (k) => k.key).slice(0, 16), fingerprints: uniq(fingerprints, (f) => f).slice(0, 16) };
}

interface Kdf {
  type: 'argon2id';
  iterations: number;
  memoryKiB: number;
  parallelism: number;
}

/** The weakest KDF Arx clients accept; a server asking for less is trying to make the auth key cheap. */
const MIN_KDF = { iterations: 2, memoryKiB: 32 * 1024, parallelism: 1 };

interface ItemRecord {
  id: string;
  revision: number;
  data: string | null;
}

interface Session {
  token: string;
  userId: string;
  userKey: CryptoKey;
  cursor: number;
  items: Map<string, ItemRecord>;
  nodes: string[];
  baseUrl: string;
}

const b64urlToBytes = (text: string): Uint8Array<ArrayBuffer> => {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('invalid base64url');
  return new Uint8Array(Buffer.from(text, 'base64url'));
};

const bytesToB64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

async function aesKey(raw: Uint8Array): Promise<CryptoKey> {
  // Not extractable: the key can be used by this process but not read back out of WebCrypto.
  return crypto.subtle.importKey('raw', new Uint8Array(raw), { name: 'AES-GCM' }, false, ['decrypt']);
}

async function decryptEncString(key: CryptoKey, enc: string, aad: string): Promise<Uint8Array> {
  const parts = enc.split('.');
  if (parts.length !== 3 || parts[0] !== '1') throw new Error('unsupported EncString');
  const iv = b64urlToBytes(parts[1] as string);
  const ct = b64urlToBytes(parts[2] as string);
  if (iv.length !== 12) throw new Error('malformed EncString');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) }, key, ct);
  return new Uint8Array(pt);
}

export async function arxMasterKey(password: string, salt: Uint8Array, kdf: Kdf): Promise<Buffer> {
  if (
    kdf.type !== 'argon2id' ||
    !(kdf.iterations >= MIN_KDF.iterations) ||
    !(kdf.memoryKiB >= MIN_KDF.memoryKiB) ||
    !(kdf.parallelism >= MIN_KDF.parallelism) ||
    kdf.iterations > 100 ||
    kdf.memoryKiB > 1024 * 1024 ||
    kdf.parallelism > 16
  ) {
    throw new SufoxError('VAULT_UNAVAILABLE', 'the Arx server asked for key derivation parameters outside the accepted range');
  }
  const message = Buffer.from(password.normalize('NFC'), 'utf8');
  return new Promise((resolve, reject) => {
    argon2('argon2id', { message, nonce: salt, parallelism: kdf.parallelism, tagLength: 32, memory: kdf.memoryKiB, passes: kdf.iterations }, (err, key) => {
      message.fill(0);
      if (err) reject(err);
      else resolve(Buffer.from(key));
    });
  });
}

export function arxHkdf(masterKey: Uint8Array, info: 'arx/v1/auth' | 'arx/v1/wrap'): Buffer {
  return Buffer.from(hkdfSync('sha256', masterKey, new Uint8Array(0), Buffer.from(info, 'utf8'), 32));
}

function normalizeServerUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new SufoxError('INVALID_REQUEST', 'the Arx server address is not a URL');
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new SufoxError('INVALID_REQUEST', 'the Arx server must be reached over https');
  }
  if (url.username || url.password) throw new SufoxError('INVALID_REQUEST', 'the Arx server address must not contain credentials');
  return url.origin + url.pathname.replace(/\/+$/, '');
}

class ArxHttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

class ArxNetworkError extends Error {}

export class ArxVault implements VaultProvider {
  readonly id = 'arx';
  private config: ArxConfig | null;
  private session: Session | null = null;
  private readonly fetchFn: typeof fetch;

  constructor(config: ArxConfig | null = null, fetchFn: typeof fetch = globalThis.fetch.bind(globalThis)) {
    this.config = config ? { serverUrl: normalizeServerUrl(config.serverUrl), email: config.email.trim().toLowerCase() } : null;
    this.fetchFn = fetchFn;
  }

  get unlocked(): boolean {
    return this.session !== null;
  }

  getConfig(): ArxConfig | null {
    return this.config ? { ...this.config } : null;
  }

  /** Changing the account always ends the current session. */
  async configure(config: ArxConfig | null): Promise<void> {
    await this.lock();
    this.config = config ? { serverUrl: normalizeServerUrl(config.serverUrl), email: config.email.trim().toLowerCase() } : null;
  }

  async status(): Promise<VaultStatusView> {
    return {
      id: this.id,
      label: 'Arx',
      available: true,
      locked: this.session === null,
      configured: this.config !== null,
      detail: this.config ? `${this.config.email} @ ${this.config.serverUrl}` : 'not connected',
      protection: 'Secrets stay in your Arx vault, encrypted with your master password. Sufox holds the vault key in memory only while unlocked.',
    };
  }

  private async http<T>(baseUrl: string, method: string, path: string, body?: unknown, token?: string): Promise<T> {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (token) headers.authorization = `Bearer ${token}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15_000);
    let res: Response;
    let text: string;
    try {
      res = await this.fetchFn(`${baseUrl}${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: 'error',
        signal: controller.signal,
      });
      text = await res.text();
    } catch {
      throw new ArxNetworkError('unreachable');
    } finally {
      clearTimeout(timer);
    }
    let json: unknown = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (!res.ok) {
      const code = typeof (json as { error?: unknown })?.error === 'string' ? (json as { error: string }).error : `http_${res.status}`;
      throw new ArxHttpError(res.status, code);
    }
    if (json === null || typeof json !== 'object') throw new ArxHttpError(res.status, 'bad_response');
    return json as T;
  }

  private mapError(e: unknown): SufoxError {
    if (e instanceof SufoxError) return e;
    if (e instanceof ArxNetworkError) return new SufoxError('VAULT_UNAVAILABLE', 'the Arx server is unreachable');
    if (e instanceof ArxHttpError) {
      switch (e.code) {
        case 'invalid_credentials':
          return new SufoxError('AUTH_FAILED', 'wrong Arx e-mail or master password');
        case 'two_factor_required':
          return new SufoxError('AUTH_FAILED', 'Arx asks for a two-factor code', { twoFactorRequired: true });
        case 'invalid_two_factor':
          return new SufoxError('AUTH_FAILED', 'wrong or already used two-factor code', { twoFactorRequired: true });
        case 'rate_limited':
          return new SufoxError('RATE_LIMITED', 'Arx is rate-limiting sign-in attempts; try again later');
        case 'unauthorized':
          return new SufoxError('VAULT_LOCKED', 'the Arx session has ended; sign in again in the Sufox UI');
        default:
          return new SufoxError('VAULT_UNAVAILABLE', 'the Arx server returned an error');
      }
    }
    return new SufoxError('VAULT_UNAVAILABLE', 'Arx is unavailable');
  }

  /** Signs in. The master password is used to derive keys and is not kept. */
  async login(masterPassword: string, totp?: string): Promise<void> {
    if (!this.config) throw new SufoxError('INVALID_REQUEST', 'Arx is not configured');
    const { serverUrl, email } = this.config;
    await this.lock();
    let masterKey: Buffer | null = null;
    let wrapRaw: Buffer | null = null;
    let userRaw: Uint8Array | null = null;
    try {
      const pre = await this.http<{ kdf: Kdf; salt: string }>(serverUrl, 'POST', '/api/auth/prelogin', { email });
      masterKey = await arxMasterKey(masterPassword, b64urlToBytes(pre.salt), pre.kdf);
      const authKey = bytesToB64url(arxHkdf(masterKey, 'arx/v1/auth'));
      wrapRaw = arxHkdf(masterKey, 'arx/v1/wrap');
      const body: Record<string, unknown> = {
        email,
        authKey,
        device: { name: `Sufox · ${hostname()}`.slice(0, 60), type: 'cli' },
      };
      if (totp) body.totp = totp;
      const res = await this.http<{ token: string; account: { id: string; protectedUserKey: string } }>(serverUrl, 'POST', '/api/auth/login', body);
      if (typeof res.token !== 'string' || typeof res.account?.id !== 'string') {
        throw new SufoxError('VAULT_UNAVAILABLE', 'unexpected answer from the Arx server');
      }
      const wrapKey = await aesKey(wrapRaw);
      try {
        userRaw = await decryptEncString(wrapKey, res.account.protectedUserKey, 'arx/v1/user-key');
      } catch {
        throw new SufoxError('AUTH_FAILED', 'the Arx vault key could not be unwrapped with this master password');
      }
      this.session = {
        token: res.token,
        userId: res.account.id,
        userKey: await aesKey(userRaw),
        cursor: 0,
        items: new Map(),
        nodes: [],
        baseUrl: serverUrl,
      };
    } catch (e) {
      throw this.mapError(e);
    } finally {
      masterKey?.fill(0);
      wrapRaw?.fill(0);
      userRaw?.fill(0);
    }
    await this.sync();
  }

  private need(): Session {
    if (!this.session) throw new SufoxError('VAULT_LOCKED', 'Arx is locked; sign in in the Sufox UI');
    return this.session;
  }

  private applySync(s: Session, res: { revision: number; full: boolean; items: ItemRecord[]; nodes?: string[] }): void {
    if (res.full) s.items.clear();
    for (const item of res.items ?? []) {
      if (typeof item?.id !== 'string') continue;
      if (item.data === null) s.items.delete(item.id);
      else if (typeof item.data === 'string') s.items.set(item.id, { id: item.id, revision: item.revision, data: item.data });
    }
    if (typeof res.revision === 'number') s.cursor = res.revision;
    if (Array.isArray(res.nodes)) s.nodes = res.nodes.filter((n) => typeof n === 'string' && n.startsWith('https://'));
  }

  /**
   * Fetches changes since the last sync. If the node is unreachable, tries the other cluster nodes the
   * server announced (https only); a new node starts from a full sync, as Arx clients do.
   */
  async sync(): Promise<void> {
    const s = this.need();
    type SyncRes = { revision: number; full: boolean; items: ItemRecord[]; nodes?: string[] };
    try {
      this.applySync(s, await this.http<SyncRes>(s.baseUrl, 'GET', `/api/sync?since=${s.cursor}`, undefined, s.token));
      return;
    } catch (e) {
      if (e instanceof ArxHttpError && e.code === 'unauthorized') {
        await this.dropSession();
        throw this.mapError(e);
      }
      if (!(e instanceof ArxNetworkError)) throw this.mapError(e);
      for (const node of s.nodes) {
        if (node === s.baseUrl) continue;
        try {
          const res = await this.http<SyncRes>(node, 'GET', '/api/sync?since=0', undefined, s.token);
          s.baseUrl = node;
          this.applySync(s, res);
          return;
        } catch {
          // try the next node
        }
      }
      throw this.mapError(e);
    }
  }

  private async decryptItem(s: Session, record: ItemRecord): Promise<Record<string, unknown> | null> {
    if (!record.data) return null;
    try {
      const bytes = await decryptEncString(s.userKey, record.data, `arx/v1/item/${s.userId}/${record.id}`);
      try {
        const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
        return value && typeof value === 'object' ? (value as Record<string, unknown>) : null;
      } finally {
        bytes.fill(0);
      }
    } catch {
      // Wrong key (vault re-keyed elsewhere) or a record moved by the server: treated as unreadable.
      return null;
    }
  }

  private summarize(id: string, item: Record<string, unknown>): ArxItemSummary | null {
    const type = typeof item.type === 'string' ? item.type : '';
    if (type !== 'login' && type !== 'note' && type !== 'ssh' && type !== 'server') return null;
    if (typeof item.trashedAt === 'string') return null;
    // A "server" item keeps the account and its password under `server`, with the address instead of URIs.
    const server = type === 'server' ? ((item.server ?? {}) as Record<string, unknown>) : null;
    const login = server ?? ((item.login ?? {}) as Record<string, unknown>);
    const address = server && typeof server.host === 'string' && server.host !== '' ? [`${server.host}${typeof server.port === 'number' && server.port !== 22 ? `:${server.port}` : ''}`] : [];
    const uris = server ? address : Array.isArray(login.uris) ? login.uris.map((u) => (typeof (u as { uri?: unknown })?.uri === 'string' ? (u as { uri: string }).uri : '')).filter(Boolean) : [];
    const fields = Array.isArray(item.fields)
      ? item.fields
          .filter((f) => typeof (f as { name?: unknown })?.name === 'string' && typeof (f as { value?: unknown })?.value === 'string' && (f as { value: string }).value !== '')
          .map((f) => (f as { name: string }).name)
      : [];
    return {
      id,
      type,
      name: typeof item.name === 'string' ? item.name.slice(0, 200) : '',
      username: typeof login.username === 'string' ? login.username.slice(0, 200) : '',
      uris: uris.slice(0, 5).map((u) => u.slice(0, 200)),
      hasPassword: typeof login.password === 'string' && login.password !== '',
      fields,
    };
  }

  /** Items whose name, user name or address contains the query. Returns no secret values. */
  async search(query: string, limit = 40): Promise<ArxItemSummary[]> {
    const s = this.need();
    try {
      await this.sync();
    } catch (e) {
      if (!this.session) throw e;
      // Offline: search what is cached.
    }
    const q = query.trim().toLowerCase();
    const out: ArxItemSummary[] = [];
    for (const record of s.items.values()) {
      const item = await this.decryptItem(s, record);
      if (!item) continue;
      const summary = this.summarize(record.id, item);
      if (!summary) continue;
      const hay = `${summary.name}\n${summary.username}\n${summary.uris.join('\n')}`.toLowerCase();
      if (q === '' || hay.includes(q)) out.push(summary);
    }
    // Server items are what a sudo password belongs to: they come first.
    return out.sort((a, b) => Number(b.type === 'server') - Number(a.type === 'server') || a.name.localeCompare(b.name)).slice(0, limit);
  }

  /**
   * Every "server" item, after a successful sync: the list Sufox keeps its hosts in step with. A failed
   * sync throws instead of answering from the cache, so a server that is merely unreachable is never taken
   * for one removed from Arx.
   */
  async serverItems(): Promise<ArxServerList> {
    const s = this.need();
    await this.sync();
    const out: ArxServerList = { servers: [], trashed: [], unreadable: [], skipped: [], otherTypes: {}, undecryptable: 0 };
    for (const record of s.items.values()) {
      const item = await this.decryptItem(s, record);
      if (!item) {
        out.unreadable.push(record.id);
        out.undecryptable++;
        continue;
      }
      if (item.type !== 'server') {
        if (typeof item.trashedAt !== 'string') {
          const type = typeof item.type === 'string' ? item.type.slice(0, 20) : 'unknown';
          out.otherTypes[type] = (out.otherTypes[type] ?? 0) + 1;
        }
        continue;
      }
      if (typeof item.trashedAt === 'string') {
        out.trashed.push(record.id);
        continue;
      }
      const name = typeof item.name === 'string' ? item.name.slice(0, 200) : '';
      const server = (item.server ?? {}) as Record<string, unknown>;
      const host = typeof server.host === 'string' ? server.host.trim() : '';
      const username = typeof server.username === 'string' ? server.username.trim() : '';
      const port = server.port === undefined || server.port === null ? 22 : server.port;
      const why = !host
        ? 'it has no address in Arx'
        : !username
          ? 'it has no account (user name) in Arx: Sufox needs the account it logs in as'
          : typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535
            ? 'its port in Arx is not a valid port'
            : null;
      if (why) {
        out.unreadable.push(record.id);
        out.skipped.push({ id: record.id, name: name || host, why });
        continue;
      }
      const fields = Array.isArray(item.fields) ? (item.fields as { name?: unknown; value?: unknown }[]) : [];
      const named = (names: Set<string>) => fields.filter((f) => typeof f?.name === 'string' && typeof f.value === 'string' && names.has(f.name.trim().toLowerCase())).map((f) => f.value as string);
      const keyText = named(HOST_KEY_FIELDS).join('\n');
      const parsed = parseHostKeyText(keyText);
      out.servers.push({
        id: record.id,
        name,
        host: host.slice(0, 253),
        port: port as number,
        username: username.slice(0, 64),
        hasPassword: typeof server.password === 'string' && server.password !== '',
        hostKeys: parsed.keys,
        hostKeyFingerprints: parsed.fingerprints,
        environment: named(ENVIRONMENT_FIELDS)[0]?.trim().toLowerCase().slice(0, 32) ?? null,
      });
    }
    out.servers.sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
    return out;
  }

  async describe(locator: string): Promise<ArxItemSummary | null> {
    const s = this.need();
    const { itemId } = parseArxLocator(locator);
    const record = s.items.get(itemId);
    if (!record) return null;
    const item = await this.decryptItem(s, record);
    return item ? this.summarize(itemId, item) : null;
  }

  async has(locator: string): Promise<boolean> {
    const s = this.need();
    const { itemId } = parseArxLocator(locator);
    return s.items.has(itemId);
  }

  async get(locator: string): Promise<Uint8Array> {
    const s = this.need();
    const { itemId, field } = parseArxLocator(locator);
    try {
      // Pick up a password changed in Arx since the last request.
      await this.sync();
    } catch (e) {
      if (!this.session) throw e;
      // The server is unreachable: the cached ciphertext is still good unless the password was rotated.
    }
    const record = s.items.get(itemId);
    if (!record) throw new SufoxError('CREDENTIAL_MISSING', 'the linked Arx item no longer exists');
    const item = await this.decryptItem(s, record);
    if (!item) throw new SufoxError('VAULT_UNAVAILABLE', 'the linked Arx item could not be decrypted; sign in to Arx again');
    if (typeof item.trashedAt === 'string') throw new SufoxError('CREDENTIAL_MISSING', 'the linked Arx item is in the trash');
    let value: unknown;
    if (field === null) value = ((item.type === 'server' ? item.server : item.login) as Record<string, unknown> | undefined)?.password;
    else if (Array.isArray(item.fields)) {
      value = (item.fields.find((f) => (f as { name?: unknown })?.name === field) as { value?: unknown } | undefined)?.value;
    }
    if (typeof value !== 'string' || value === '') {
      throw new SufoxError('CREDENTIAL_MISSING', 'the linked Arx item has no value in the chosen field');
    }
    return new TextEncoder().encode(value);
  }

  private async dropSession(): Promise<void> {
    this.session = null;
  }

  async lock(): Promise<void> {
    const s = this.session;
    this.session = null;
    if (!s) return;
    s.items.clear();
    try {
      await this.http(s.baseUrl, 'POST', '/api/auth/logout', {}, s.token);
    } catch {
      // Best effort: the key is gone from memory either way; the session expires on the server.
    }
  }
}

export function arxLocator(itemId: string, field: string | null = null): string {
  return field === null ? itemId : `${itemId}/field/${encodeURIComponent(field)}`;
}

export function parseArxLocator(locator: string): { itemId: string; field: string | null } {
  const m = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\/field\/(.+))?$/.exec(locator);
  if (!m) throw new SufoxError('INTERNAL', 'malformed Arx reference');
  return { itemId: m[1] as string, field: m[2] === undefined ? null : decodeURIComponent(m[2]) };
}
