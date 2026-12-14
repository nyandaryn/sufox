/**
 * Audit log (spec §10.5). Records that something was asked, by whom, what was decided and how it ended.
 * It never stores passwords, authentication exchanges or command output, and arguments are stored only
 * after redaction.
 *
 * Each event carries the hash of the previous one. That makes casual edits and deletions detectable
 * (`verify`), nothing more: whoever can rewrite the file can rewrite the chain. It is not tamper-proof.
 */
import type { Database } from 'bun:sqlite';
import { type AuditEventView, canonicalJson, sha256Hex } from '@sufox/shared';

export interface AuditInput {
  type: string;
  requestId?: string | null;
  sessionId?: string | null;
  hostId?: string | null;
  hostAlias?: string | null;
  details?: Record<string, unknown>;
}

export interface AuditQuery {
  hostAlias?: string;
  sessionId?: string;
  requestId?: string;
  type?: string;
  since?: string;
  until?: string;
  limit?: number;
  beforeId?: number;
}

const GENESIS = '0'.repeat(64);

export class AuditLog {
  constructor(
    private readonly db: Database,
    private readonly now: () => number = Date.now,
  ) {}

  append(e: AuditInput): void {
    const ts = new Date(this.now()).toISOString();
    const details = JSON.stringify(e.details ?? {});
    const body = canonicalJson({
      ts,
      type: e.type,
      requestId: e.requestId ?? null,
      sessionId: e.sessionId ?? null,
      hostId: e.hostId ?? null,
      hostAlias: e.hostAlias ?? null,
      details: JSON.parse(details),
    });
    // The previous hash is read from the file in the same write transaction, not remembered: whatever else
    // wrote to this database since, the new event links to the event that is really last.
    this.db
      .transaction(() => {
        const row = this.db.query('SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1').get() as { hash: string } | null;
        const prev = row?.hash ?? GENESIS;
        const hash = sha256Hex(`${prev}\n${body}`);
        this.db
          .query(
            `INSERT INTO audit_events (ts, type, request_id, session_id, host_id, host_alias, details, prev_hash, hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(ts, e.type, e.requestId ?? null, e.sessionId ?? null, e.hostId ?? null, e.hostAlias ?? null, details, prev, hash);
      })
      .immediate();
  }

  query(q: AuditQuery = {}): AuditEventView[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    const add = (clause: string, value: string | number | undefined) => {
      if (value === undefined || value === '') return;
      where.push(clause);
      params.push(value);
    };
    add('host_alias = ?', q.hostAlias);
    add('session_id = ?', q.sessionId);
    add('request_id = ?', q.requestId);
    add('type LIKE ?', q.type ? `${q.type}%` : undefined);
    add('ts >= ?', q.since);
    add('ts <= ?', q.until);
    add('id < ?', q.beforeId);
    const limit = Math.min(Math.max(q.limit ?? 100, 1), 1000);
    const rows = this.db
      .query(
        `SELECT id, ts, type, request_id, session_id, host_alias, details FROM audit_events
         ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ${limit}`,
      )
      .all(...params) as { id: number; ts: string; type: string; request_id: string | null; session_id: string | null; host_alias: string | null; details: string }[];
    return rows.map((r) => ({
      id: r.id,
      ts: r.ts,
      type: r.type,
      requestId: r.request_id,
      sessionId: r.session_id,
      hostAlias: r.host_alias,
      details: JSON.parse(r.details) as Record<string, unknown>,
    }));
  }

  /** Walks the chain. Returns the id of the first event that does not fit, or `null` when it is intact. */
  verify(): { ok: boolean; events: number; brokenAt: number | null } {
    const rows = this.db.query('SELECT id, ts, type, request_id, session_id, host_id, host_alias, details, prev_hash, hash FROM audit_events ORDER BY id').all() as {
      id: number;
      ts: string;
      type: string;
      request_id: string | null;
      session_id: string | null;
      host_id: string | null;
      host_alias: string | null;
      details: string;
      prev_hash: string;
      hash: string;
    }[];
    let prev: string | null = null;
    for (const r of rows) {
      // After retention removed the oldest events, the first remaining one is the new anchor.
      if (prev !== null && r.prev_hash !== prev) return { ok: false, events: rows.length, brokenAt: r.id };
      let details: unknown;
      try {
        details = JSON.parse(r.details);
      } catch {
        return { ok: false, events: rows.length, brokenAt: r.id };
      }
      const body = canonicalJson({
        ts: r.ts,
        type: r.type,
        requestId: r.request_id,
        sessionId: r.session_id,
        hostId: r.host_id,
        hostAlias: r.host_alias,
        details,
      });
      if (sha256Hex(`${r.prev_hash}\n${body}`) !== r.hash) return { ok: false, events: rows.length, brokenAt: r.id };
      prev = r.hash;
    }
    return { ok: true, events: rows.length, brokenAt: null };
  }

  /** Removes events older than the retention period. Returns how many were removed. */
  purge(retentionDays: number): number {
    if (!(retentionDays > 0)) return 0;
    const cutoff = new Date(this.now() - retentionDays * 86_400_000).toISOString();
    const res = this.db.query('DELETE FROM audit_events WHERE ts < ?').run(cutoff);
    return Number(res.changes);
  }
}
