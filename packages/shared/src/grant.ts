/**
 * Signed one-time grants for Sufox Remote (spec §7.1, V2).
 *
 * The broker signs a grant only after a trusted approval. The server-side gate (`sufox-remote`) runs
 * nothing without a grant that: is signed by a key it trusts, names this server as audience, has not
 * expired, has a nonce it has never seen, and passes the server's own policy. Holding the SSH key is not
 * enough to run anything.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { canonicalJson } from './digest.ts';

export interface Grant {
  v: 1;
  /** Audience: the name the target server was installed with. */
  aud: string;
  /** Issued-at and expiry, seconds since the epoch. */
  iat: number;
  exp: number;
  /** 32 hex characters; a gate accepts each nonce once. */
  nonce: string;
  /** Request id at the broker, for correlating both audit logs. */
  rid: string;
  runAs: string;
  argv: string[];
  timeoutSec: number;
}

export interface SignedGrant {
  /** base64url of the canonical JSON of the grant: exactly the bytes that were signed. */
  g: string;
  /** base64url Ed25519 signature over those bytes, prefixed by a domain separator. */
  s: string;
  /** Key id: first 16 hex characters of SHA-256 of the raw public key. */
  k: string;
}

const DOMAIN = Buffer.from('sufox/grant/v1\n');

export interface SigningKey {
  /** PKCS#8 DER, base64. Lives only in the vault. */
  privateKey: string;
  /** Raw 32-byte public key, base64. */
  publicKey: string;
  keyId: string;
}

export function keyIdOf(publicKeyB64: string): string {
  return createHash('sha256').update(Buffer.from(publicKeyB64, 'base64')).digest('hex').slice(0, 16);
}

export function generateSigningKey(): SigningKey {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const publicKeyB64 = Buffer.from(raw).toString('base64');
  return {
    privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    publicKey: publicKeyB64,
    keyId: keyIdOf(publicKeyB64),
  };
}

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function signGrant(grant: Grant, key: SigningKey): SignedGrant {
  const body = Buffer.from(canonicalJson(grant), 'utf8');
  const priv = createPrivateKey({ key: Buffer.from(key.privateKey, 'base64'), format: 'der', type: 'pkcs8' });
  const sig = sign(null, Buffer.concat([DOMAIN, body]), priv);
  return { g: body.toString('base64url'), s: sig.toString('base64url'), k: key.keyId };
}

export type GrantCheck = { ok: true; grant: Grant } | { ok: false; reason: string };

/** Signature and shape only. Audience, time, replay and policy are the gate's own checks. */
export function verifyGrant(signed: SignedGrant, trusted: ReadonlyMap<string, string>): GrantCheck {
  if (typeof signed?.g !== 'string' || typeof signed.s !== 'string' || typeof signed.k !== 'string') {
    return { ok: false, reason: 'MALFORMED' };
  }
  const pub = trusted.get(signed.k);
  if (!pub) return { ok: false, reason: 'UNKNOWN_KEY' };
  let body: Buffer;
  let sig: Buffer;
  try {
    body = Buffer.from(signed.g, 'base64url');
    sig = Buffer.from(signed.s, 'base64url');
    const raw = Buffer.from(pub, 'base64');
    if (raw.length !== 32 || sig.length !== 64) return { ok: false, reason: 'MALFORMED' };
    const key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
    if (!verify(null, Buffer.concat([DOMAIN, body]), key, sig)) return { ok: false, reason: 'BAD_SIGNATURE' };
  } catch {
    return { ok: false, reason: 'BAD_SIGNATURE' };
  }
  let grant: Grant;
  try {
    grant = JSON.parse(body.toString('utf8')) as Grant;
  } catch {
    return { ok: false, reason: 'MALFORMED' };
  }
  if (
    grant?.v !== 1 ||
    typeof grant.aud !== 'string' ||
    !Number.isInteger(grant.iat) ||
    !Number.isInteger(grant.exp) ||
    typeof grant.nonce !== 'string' ||
    !/^[0-9a-f]{32}$/.test(grant.nonce) ||
    typeof grant.rid !== 'string' ||
    typeof grant.runAs !== 'string' ||
    !/^[a-z_][a-z0-9_.-]*\$?$/i.test(grant.runAs) ||
    !Array.isArray(grant.argv) ||
    grant.argv.length === 0 ||
    grant.argv.length > 256 ||
    !grant.argv.every((a) => typeof a === 'string' && !a.includes('\0')) ||
    !Number.isInteger(grant.timeoutSec)
  ) {
    return { ok: false, reason: 'MALFORMED' };
  }
  // The signed bytes must be the canonical form: no second encoding of the same grant is accepted.
  if (canonicalJson(grant) !== body.toString('utf8')) return { ok: false, reason: 'MALFORMED' };
  return { ok: true, grant };
}
