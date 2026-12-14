# 0006. Data model, state machine, recovery

Status: accepted, 2026-12-14.

## Decision

SQLite through `bun:sqlite`, WAL mode, one file, mode `0600`: `hosts`, `sessions`, `requests`, `batches`,
`permissions`, `audit_events`, `settings`.

**Request states**

```
pending_approval ─approve→ approved ─→ executing ─→ succeeded | failed | unknown
        │                     │            └─ cancel → cancelled (stop confirmed) | unknown
        ├─ deny → denied      └─ re-check fails → rejected
        ├─ timeout → expired
        └─ cancel / lock / panic → cancelled | denied
```

- Each transition is `UPDATE requests SET status = ? WHERE id = ? AND status = ?`. The row count decides
  who won; there is no read-then-write.
- A request is immutable. Its canonical JSON is hashed (`specDigest`); the UI sends the digest back with
  the approval, and it is compared again before execution together with the host binding, lock state,
  session and permission validity.
- The approval is consumed in the same statement that moves the request to `executing`.
- **Restart**: `executing → unknown`, `approved → cancelled`, `pending_approval → expired`. Nothing is
  resumed or re-run.
- **Results** (stdout, stderr) stay in memory for 30 minutes for the session that asked, then are
  dropped. The database keeps the arguments after secret redaction, the exit status and timings.
- **Batches** are immutable lists; the person approves a subset; items run in order and stop at the first
  failure.
- **Permissions**: session + host + kind + run-as + one constraint per argument position (`eq`, `oneOf`,
  or a full-match pattern; the program itself must be exact), a lifetime of 30 s to 8 h, an optional use
  count. Not for file writes, not for commands that need typed confirmation, not for shells or
  interpreters, and not on environments where the owner switched them off (production by default).
- **Audit**: append-only table; each event stores the SHA-256 of the previous one. `verify` detects edits
  and removals in the middle. Retention is configurable; after old events are removed the oldest remaining
  one is the anchor, so removal of the oldest or the newest events cannot be told from retention.
- **Lock** is persisted, so a restart does not unlock.

## Rejected

- Keeping output in the database: output is where secrets end up by accident.
- Resuming `approved` requests after a restart: the person approved minutes ago under different
  circumstances.
- A plain log file for audit: no queries by session, harder to keep consistent with request state.

## Cost

An agent that asks for a result after 30 minutes gets the status and exit code but no output. The audit
chain proves order, not authorship.
