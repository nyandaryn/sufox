/**
 * Keeping hosts in step with the "server" items of Arx: the pure parts. The broker applies the result
 * (`Broker.syncArx`); here are only the rules for names, environments and host keys.
 */
import type { Environment } from '@sufox/shared';
import { fingerprint, type PinnedHostKey } from '@sufox/ssh';
import type { ArxServerItem } from '@sufox/vault';

const ENVIRONMENTS: Record<string, Environment> = {
  development: 'development',
  dev: 'development',
  staging: 'staging',
  stage: 'staging',
  production: 'production',
  prod: 'production',
  other: 'other',
};

/** The environment named in the item's "environment" field, or `null` when there is none Sufox knows. */
export function arxEnvironment(value: string | null): Environment | null {
  return value === null ? null : (ENVIRONMENTS[value.trim().toLowerCase()] ?? null);
}

/**
 * A host name in Sufox for an Arx item: the item's name made fit for an alias, or the address when the
 * name has nothing usable. `taken` holds names already in use; a clash gets a number.
 */
export function arxAlias(item: Pick<ArxServerItem, 'name' | 'host'>, taken: ReadonlySet<string>): string {
  const clean = (text: string) =>
    text
      .normalize('NFKD')
      .replace(/[^A-Za-z0-9._-]+/g, '-')
      .replace(/-{2,}/g, '-')
      .replace(/^[^A-Za-z0-9]+|[-.]+$/g, '')
      .slice(0, 100);
  const base = clean(item.name) || clean(item.host) || 'arx-server';
  if (!taken.has(base)) return base;
  for (let i = 2; ; i++) {
    const name = `${base}-${i}`;
    if (!taken.has(name)) return name;
  }
}

/** Host keys written in full in the item: they can be pinned without asking the server for anything. */
export function arxFullKeys(item: Pick<ArxServerItem, 'hostKeys'>): PinnedHostKey[] {
  return item.hostKeys.filter((k) => /^[a-z0-9@.-]+$/.test(k.type) && /^[A-Za-z0-9+/]+=*$/.test(k.key)).map((k) => ({ type: k.type, key: k.key, fingerprint: fingerprint(k.key) }));
}

/** Whether the item says anything about the server's host key. */
export function arxHasKeyInfo(item: Pick<ArxServerItem, 'hostKeys' | 'hostKeyFingerprints'>): boolean {
  return item.hostKeys.length > 0 || item.hostKeyFingerprints.length > 0;
}

/**
 * Of the keys a server presented, those the item vouches for. Only these are pinned: a key the item does
 * not name proves nothing about the server, whatever else it presented next to it.
 */
export function arxVouched(item: Pick<ArxServerItem, 'hostKeys' | 'hostKeyFingerprints'>, scanned: readonly PinnedHostKey[]): PinnedHostKey[] {
  const known = new Set([...item.hostKeyFingerprints, ...arxFullKeys(item).map((k) => k.fingerprint)]);
  return scanned.filter((k) => known.has(k.fingerprint));
}
