/**
 * The boundary between the broker core and wherever secrets actually live (spec §5).
 *
 * A provider is only ever reached from the broker process, after a trusted approval. Nothing in the agent
 * channel can name a provider, a locator or a credential reference.
 */
import { SufoxError, type VaultStatusView } from '@sufox/shared';

export interface VaultProvider {
  readonly id: string;
  status(): Promise<VaultStatusView>;
  /** Whether a secret is stored under this locator. Fails closed (throws) when that cannot be known. */
  has(locator: string): Promise<boolean>;
  /** The secret as bytes. The caller overwrites the buffer after use. */
  get(locator: string): Promise<Uint8Array>;
  /** Absent on read-only sources such as Arx, where the user manages entries in their own client. */
  set?(locator: string, secret: Uint8Array): Promise<void>;
  delete?(locator: string): Promise<void>;
  /** Drops everything that would let the provider produce a secret without the user. */
  lock(): Promise<void>;
}

export interface CredentialRef {
  provider: string;
  locator: string;
}

export function parseRef(ref: string): CredentialRef {
  const i = ref.indexOf(':');
  if (i <= 0 || i === ref.length - 1) throw new SufoxError('INTERNAL', 'malformed credential reference');
  return { provider: ref.slice(0, i), locator: ref.slice(i + 1) };
}

export function formatRef(ref: CredentialRef): string {
  return `${ref.provider}:${ref.locator}`;
}

/** Routes credential references to the provider named in them. */
export class Vaults {
  private readonly providers = new Map<string, VaultProvider>();

  register(provider: VaultProvider): void {
    this.providers.set(provider.id, provider);
  }

  provider(id: string): VaultProvider {
    const p = this.providers.get(id);
    if (!p) throw new SufoxError('VAULT_UNAVAILABLE', `secret store "${id}" is not available`);
    return p;
  }

  list(): VaultProvider[] {
    return [...this.providers.values()];
  }

  async statuses(): Promise<VaultStatusView[]> {
    const out: VaultStatusView[] = [];
    for (const p of this.providers.values()) {
      try {
        out.push(await p.status());
      } catch {
        out.push({
          id: p.id,
          label: p.id,
          available: false,
          locked: true,
          configured: false,
          detail: 'status unavailable',
          protection: '',
        });
      }
    }
    return out;
  }

  has(ref: string): Promise<boolean> {
    const r = parseRef(ref);
    return this.provider(r.provider).has(r.locator);
  }

  get(ref: string): Promise<Uint8Array> {
    const r = parseRef(ref);
    return this.provider(r.provider).get(r.locator);
  }

  async set(ref: string, secret: Uint8Array): Promise<void> {
    const r = parseRef(ref);
    const p = this.provider(r.provider);
    if (!p.set) throw new SufoxError('INVALID_REQUEST', `secret store "${p.id}" is read-only`);
    await p.set(r.locator, secret);
  }

  async delete(ref: string): Promise<void> {
    const r = parseRef(ref);
    const p = this.provider(r.provider);
    if (p.delete) await p.delete(r.locator);
  }

  async lockAll(): Promise<void> {
    await Promise.allSettled(this.list().map((p) => p.lock()));
  }
}

/** For tests only: secrets in process memory. Never registered by the daemon. */
export class MemoryVault implements VaultProvider {
  readonly id: string;
  private readonly entries = new Map<string, Uint8Array>();
  locked = false;
  reads = 0;

  constructor(id = 'memory') {
    this.id = id;
  }

  async status(): Promise<VaultStatusView> {
    return {
      id: this.id,
      label: 'In-memory (tests)',
      available: true,
      locked: this.locked,
      configured: true,
      detail: null,
      protection: 'none: test double',
    };
  }

  async has(locator: string): Promise<boolean> {
    if (this.locked) throw new SufoxError('VAULT_LOCKED', 'the secret store is locked');
    return this.entries.has(locator);
  }

  async get(locator: string): Promise<Uint8Array> {
    if (this.locked) throw new SufoxError('VAULT_LOCKED', 'the secret store is locked');
    const v = this.entries.get(locator);
    if (!v) throw new SufoxError('CREDENTIAL_MISSING', 'no credential is stored for this host');
    this.reads++;
    return new Uint8Array(v);
  }

  async set(locator: string, secret: Uint8Array): Promise<void> {
    if (this.locked) throw new SufoxError('VAULT_LOCKED', 'the secret store is locked');
    this.entries.set(locator, new Uint8Array(secret));
  }

  async delete(locator: string): Promise<void> {
    this.entries.delete(locator);
  }

  async lock(): Promise<void> {
    this.locked = true;
  }
}
