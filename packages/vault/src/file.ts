/**
 * A vault file encrypted with a passphrase that only the user knows.
 *
 * Unlike the system keychain, another program running as the same user cannot read it: the key exists
 * only in the broker's memory after the user unlocks the vault in the trusted UI, and the broker marks
 * itself non-dumpable so that memory cannot be read by same-user processes (Linux). `lock` wipes the key.
 * It also works without a desktop session, so it is the answer for headless Linux: never plaintext.
 *
 * Format: Argon2id(passphrase, salt) -> 32-byte key; each entry AES-256-GCM with a random 96-bit nonce and
 * the entry name as associated data, so entries cannot be swapped.
 */
import { argon2, createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { SufoxError, type VaultStatusView } from '@sufox/shared';
import type { VaultProvider } from './provider.ts';

interface KdfParams {
  type: 'argon2id';
  passes: number;
  memoryKiB: number;
  parallelism: number;
  salt: string;
}

interface VaultFile {
  v: 1;
  kdf: KdfParams;
  /** Encryption of a fixed string: lets `unlock` tell a wrong passphrase from a damaged file. */
  check: string;
  entries: Record<string, string>;
}

const CHECK_NAME = 'sufox/vault/v1/check';
const CHECK_VALUE = Buffer.from('sufox-vault-check');
export const DEFAULT_FILE_KDF = { passes: 3, memoryKiB: 64 * 1024, parallelism: 4 };

function deriveKey(passphrase: string, kdf: KdfParams): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const message = Buffer.from(passphrase.normalize('NFC'), 'utf8');
    argon2(
      'argon2id',
      {
        message,
        nonce: Buffer.from(kdf.salt, 'base64'),
        parallelism: kdf.parallelism,
        tagLength: 32,
        memory: kdf.memoryKiB,
        passes: kdf.passes,
      },
      (err, key) => {
        message.fill(0);
        if (err) reject(err);
        else resolve(Buffer.from(key));
      },
    );
  });
}

function seal(key: Buffer, name: string, plain: Uint8Array): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(name, 'utf8'));
  const ct = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  return `${iv.toString('base64')}.${ct.toString('base64')}`;
}

function open(key: Buffer, name: string, sealed: string): Buffer {
  const [ivB64, ctB64] = sealed.split('.');
  if (!ivB64 || !ctB64) throw new Error('malformed entry');
  const iv = Buffer.from(ivB64, 'base64');
  const raw = Buffer.from(ctB64, 'base64');
  if (iv.length !== 12 || raw.length < 16) throw new Error('malformed entry');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(name, 'utf8'));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
}

export class FileVault implements VaultProvider {
  readonly id = 'file';
  private key: Buffer | null = null;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  /** Minutes of inactivity after which the key is wiped; 0 disables. */
  autoLockMinutes = 0;

  constructor(
    private readonly path: string,
    private readonly kdfDefaults = DEFAULT_FILE_KDF,
  ) {}

  private read(): VaultFile | null {
    if (!existsSync(this.path)) return null;
    try {
      const data = JSON.parse(readFileSync(this.path, 'utf8')) as VaultFile;
      if (data.v !== 1 || data.kdf?.type !== 'argon2id' || typeof data.entries !== 'object') return null;
      return data;
    } catch {
      return null;
    }
  }

  private write(data: VaultFile): void {
    const tmp = `${this.path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(data, null, 1), { mode: 0o600 });
    renameSync(tmp, this.path);
  }

  private touch(): void {
    if (this.idleTimer) clearTimeout(this.idleTimer);
    this.idleTimer = null;
    if (this.key && this.autoLockMinutes > 0) {
      this.idleTimer = setTimeout(() => void this.lock(), this.autoLockMinutes * 60_000);
      this.idleTimer.unref?.();
    }
  }

  get initialized(): boolean {
    return this.read() !== null;
  }

  get unlocked(): boolean {
    return this.key !== null;
  }

  async status(): Promise<VaultStatusView> {
    const exists = existsSync(this.path);
    const data = this.read();
    return {
      id: this.id,
      label: 'Encrypted vault file',
      available: !exists || data !== null,
      locked: this.key === null,
      configured: data !== null,
      detail: exists && data === null ? 'the vault file is damaged' : null,
      protection: 'Protected by your passphrase. Other programs running as you cannot read it while Sufox keeps its memory private; locking wipes the key.',
    };
  }

  /** Creates the vault. Refuses to replace an existing one. */
  async init(passphrase: string): Promise<void> {
    if (existsSync(this.path)) throw new SufoxError('INVALID_REQUEST', 'a vault file already exists');
    if (passphrase.length < 8) throw new SufoxError('INVALID_REQUEST', 'the passphrase must have at least 8 characters');
    const kdf: KdfParams = { type: 'argon2id', ...this.kdfDefaults, salt: randomBytes(16).toString('base64') };
    const key = await deriveKey(passphrase, kdf);
    this.write({ v: 1, kdf, check: seal(key, CHECK_NAME, CHECK_VALUE), entries: {} });
    this.key = key;
    this.touch();
  }

  async unlock(passphrase: string): Promise<void> {
    const data = this.read();
    if (!data) throw new SufoxError('VAULT_UNAVAILABLE', 'the vault file does not exist or is damaged');
    const key = await deriveKey(passphrase, data.kdf);
    try {
      const check = open(key, CHECK_NAME, data.check);
      if (check.length !== CHECK_VALUE.length || !timingSafeEqual(check, CHECK_VALUE)) throw new Error('mismatch');
    } catch {
      key.fill(0);
      throw new SufoxError('AUTH_FAILED', 'wrong vault passphrase');
    }
    this.key?.fill(0);
    this.key = key;
    this.touch();
  }

  async changePassphrase(current: string, next: string): Promise<void> {
    if (next.length < 8) throw new SufoxError('INVALID_REQUEST', 'the passphrase must have at least 8 characters');
    await this.unlock(current);
    const data = this.read() as VaultFile;
    const oldKey = this.key as Buffer;
    const kdf: KdfParams = { type: 'argon2id', ...this.kdfDefaults, salt: randomBytes(16).toString('base64') };
    const newKey = await deriveKey(next, kdf);
    const entries: Record<string, string> = {};
    for (const [name, sealed] of Object.entries(data.entries)) {
      const plain = open(oldKey, name, sealed);
      entries[name] = seal(newKey, name, plain);
      plain.fill(0);
    }
    this.write({ v: 1, kdf, check: seal(newKey, CHECK_NAME, CHECK_VALUE), entries });
    oldKey.fill(0);
    this.key = newKey;
  }

  private need(): { key: Buffer; data: VaultFile } {
    if (!this.key) throw new SufoxError('VAULT_LOCKED', 'the vault is locked; unlock it in the Sufox UI');
    const data = this.read();
    if (!data) throw new SufoxError('VAULT_UNAVAILABLE', 'the vault file does not exist or is damaged');
    this.touch();
    return { key: this.key, data };
  }

  async has(locator: string): Promise<boolean> {
    // The entry names are not secret, so this works while locked: a missing credential is reported as such.
    const data = this.read();
    if (!data) return false;
    return Object.hasOwn(data.entries, locator);
  }

  async get(locator: string): Promise<Uint8Array> {
    const { key, data } = this.need();
    const sealed = data.entries[locator];
    if (sealed === undefined) throw new SufoxError('CREDENTIAL_MISSING', 'no credential is stored for this host');
    try {
      return new Uint8Array(open(key, locator, sealed));
    } catch {
      throw new SufoxError('VAULT_UNAVAILABLE', 'the stored credential could not be decrypted');
    }
  }

  async set(locator: string, secret: Uint8Array): Promise<void> {
    const { key, data } = this.need();
    data.entries[locator] = seal(key, locator, secret);
    this.write(data);
  }

  async delete(locator: string): Promise<void> {
    const data = this.read();
    if (!data || !Object.hasOwn(data.entries, locator)) return;
    delete data.entries[locator];
    this.write(data);
  }

  async lock(): Promise<void> {
    this.key?.fill(0);
    this.key = null;
    if (this.idleTimer) clearTimeout(this.idleTimer);
    this.idleTimer = null;
  }
}
