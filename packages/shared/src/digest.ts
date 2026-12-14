import { createHash } from 'node:crypto';
import type { ExecutionSpec } from './types.ts';

/** JSON with object keys sorted at every level, so equal values always serialize to equal bytes. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Digest of an execution spec. Not a signature: it only lets the trusted broker notice that what it is
 * about to run differs from what the approver saw (spec §10.2).
 */
export function specDigest(spec: ExecutionSpec): string {
  return sha256Hex(`sufox/spec/v1\n${canonicalJson(spec)}`);
}

export function batchDigest(itemDigests: readonly string[], stopOnFailure: boolean): string {
  return sha256Hex(`sufox/batch/v1\n${stopOnFailure ? 1 : 0}\n${itemDigests.join('\n')}`);
}
