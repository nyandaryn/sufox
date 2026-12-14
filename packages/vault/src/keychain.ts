/**
 * The operating system's credential store through `Bun.secrets`: Secret Service (GNOME Keyring, KWallet)
 * on Linux, Keychain on macOS, Credential Manager on Windows.
 *
 * What it protects against, measured on Linux (docs/research/feasibility.md, R01): disk theft and other
 * OS users. It does not protect against a process of the same user: once the keyring is unlocked,
 * `secret-tool lookup` returns the entry without a prompt. There is no plaintext fallback: if the store
 * is missing (headless session), the provider is unavailable and the operation stops.
 */
import { SufoxError, type VaultStatusView } from '@sufox/shared';
import type { VaultProvider } from './provider.ts';

interface SecretsApi {
  get(o: { service: string; name: string }): Promise<string | null>;
  set(o: { service: string; name: string; value: string }): Promise<void>;
  delete(o: { service: string; name: string }): Promise<boolean>;
}

export class KeychainVault implements VaultProvider {
  readonly id = 'keychain';
  private readonly api: SecretsApi | null;

  constructor(
    private readonly service = 'sufox',
    api?: SecretsApi,
  ) {
    this.api = api ?? (Bun as unknown as { secrets?: SecretsApi }).secrets ?? null;
  }

  private async probe(): Promise<string | null> {
    if (!this.api) return 'this Bun build has no Bun.secrets';
    try {
      await this.api.get({ service: this.service, name: 'sufox:availability-probe' });
      return null;
    } catch {
      return 'no credential store answered (no Secret Service in this session?)';
    }
  }

  async status(): Promise<VaultStatusView> {
    const problem = await this.probe();
    return {
      id: this.id,
      label: 'System keychain',
      available: problem === null,
      locked: false,
      configured: problem === null,
      detail: problem,
      protection: 'Protects against disk theft and other OS users. Any program running as you can read it without asking.',
    };
  }

  private need(): SecretsApi {
    if (!this.api) throw new SufoxError('VAULT_UNAVAILABLE', 'the system keychain is not available');
    return this.api;
  }

  async has(locator: string): Promise<boolean> {
    try {
      return (await this.need().get({ service: this.service, name: locator })) !== null;
    } catch (e) {
      if (e instanceof SufoxError) throw e;
      throw new SufoxError('VAULT_UNAVAILABLE', 'the system keychain did not answer');
    }
  }

  async get(locator: string): Promise<Uint8Array> {
    let value: string | null;
    try {
      value = await this.need().get({ service: this.service, name: locator });
    } catch (e) {
      if (e instanceof SufoxError) throw e;
      // The original error is dropped on purpose: it may describe the entry.
      throw new SufoxError('VAULT_UNAVAILABLE', 'the system keychain did not answer');
    }
    if (value === null) throw new SufoxError('CREDENTIAL_MISSING', 'no credential is stored for this host');
    return new TextEncoder().encode(value);
  }

  async set(locator: string, secret: Uint8Array): Promise<void> {
    try {
      await this.need().set({ service: this.service, name: locator, value: new TextDecoder().decode(secret) });
    } catch (e) {
      if (e instanceof SufoxError) throw e;
      throw new SufoxError('VAULT_UNAVAILABLE', 'the system keychain refused to store the credential');
    }
  }

  async delete(locator: string): Promise<void> {
    try {
      await this.need().delete({ service: this.service, name: locator });
    } catch (e) {
      if (e instanceof SufoxError) throw e;
      throw new SufoxError('VAULT_UNAVAILABLE', 'the system keychain did not answer');
    }
  }

  /** The keychain is locked by the OS, not by Sufox; the broker's own lock stops requests before this. */
  async lock(): Promise<void> {}
}
