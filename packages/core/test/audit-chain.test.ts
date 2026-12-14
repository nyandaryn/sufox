import { describe, expect, test } from 'bun:test';
import { AuditLog, openDatabase } from '../src/index.ts';

describe('audit chain', () => {
  test('two writers on one database keep one unbroken chain', () => {
    const db = openDatabase(':memory:');
    const a = new AuditLog(db);
    const b = new AuditLog(db);
    a.append({ type: 'broker.started', details: { n: 1 } });
    b.append({ type: 'broker.started', details: { n: 2 } });
    a.append({ type: 'vault.unlocked', details: { n: 3 } });
    expect(a.verify()).toEqual({ ok: true, events: 3, brokenAt: null });
  });
});
