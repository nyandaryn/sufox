/**
 * SQLite store for metadata and audit. It never holds a password or a key: only references to vault
 * entries. The file is private to the user (0600) but, like every file of that user, it can be read and
 * changed by any program running as them; nothing security-relevant is decided from this file alone.
 * What a secret may be used for is bound inside the vault (see `bindings` in the broker).
 */
import { Database } from 'bun:sqlite';
import { chmodSync, existsSync } from 'node:fs';

const MIGRATIONS: string[] = [
  `
  CREATE TABLE hosts (
    id TEXT PRIMARY KEY,
    alias TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL,
    ssh_user TEXT NOT NULL,
    host_keys TEXT NOT NULL,
    identity_files TEXT NOT NULL,
    certificate_files TEXT NOT NULL,
    identity_agent TEXT NOT NULL,
    environment TEXT NOT NULL,
    mode TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    verified_at TEXT,
    credential_ref TEXT,
    credential_state TEXT NOT NULL,
    sudo_path TEXT,
    probe TEXT,
    exec_policy TEXT NOT NULL,
    allow_interpreters INTEGER NOT NULL,
    restricted_actions TEXT,
    remote TEXT,
    source_alias TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    anchor_pid INTEGER NOT NULL,
    anchor_start TEXT NOT NULL,
    label TEXT NOT NULL,
    identity TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
  );
  CREATE INDEX sessions_anchor ON sessions (anchor_pid, anchor_start);

  CREATE TABLE batches (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    reason TEXT,
    stop_on_failure INTEGER NOT NULL,
    digest TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    deadline TEXT NOT NULL
  );

  CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    batch_id TEXT,
    batch_index INTEGER,
    host_id TEXT NOT NULL,
    host_alias TEXT NOT NULL,
    kind TEXT NOT NULL,
    spec TEXT NOT NULL,
    spec_digest TEXT NOT NULL,
    payload BLOB,
    reason TEXT,
    risk TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL,
    deadline TEXT NOT NULL,
    decided_at TEXT,
    decision TEXT,
    approved_digest TEXT,
    permission_id TEXT,
    grant_consumed_at TEXT,
    started_at TEXT,
    finished_at TEXT,
    exit_code INTEGER,
    duration_ms INTEGER,
    truncated INTEGER
  );
  CREATE INDEX requests_session ON requests (session_id, created_at);
  CREATE INDEX requests_status ON requests (status);
  CREATE INDEX requests_batch ON requests (batch_id, batch_index);

  CREATE TABLE permissions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    run_as TEXT,
    argv TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    usage_limit INTEGER,
    used_count INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    source_request TEXT
  );
  CREATE INDEX permissions_lookup ON permissions (session_id, host_id);

  CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    type TEXT NOT NULL,
    request_id TEXT,
    session_id TEXT,
    host_id TEXT,
    host_alias TEXT,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
  );
  CREATE INDEX audit_request ON audit_events (request_id);
  CREATE INDEX audit_ts ON audit_events (ts);

  CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  `,
  // 2: hosts kept in step with an Arx "server" item.
  `
  ALTER TABLE hosts ADD COLUMN arx TEXT;
  `,
  // 3: this computer as a host.
  `
  ALTER TABLE hosts ADD COLUMN kind TEXT NOT NULL DEFAULT 'ssh';
  `,
];

export function openDatabase(path: string): Database {
  const fresh = path === ':memory:' || !existsSync(path);
  const db = new Database(path, { create: true, strict: true });
  if (path !== ':memory:') {
    try {
      chmodSync(path, 0o600);
    } catch {
      // not ours to change; the directory is private anyway
    }
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA synchronous = FULL');
  }
  db.exec('PRAGMA foreign_keys = ON');
  db.exec('PRAGMA busy_timeout = 5000');
  const version = fresh ? 0 : ((db.query('PRAGMA user_version').get() as { user_version: number }).user_version ?? 0);
  for (let i = version; i < MIGRATIONS.length; i++) {
    db.transaction(() => {
      db.exec(MIGRATIONS[i] as string);
      db.exec(`PRAGMA user_version = ${i + 1}`);
    })();
  }
  return db;
}

export type { Database };
