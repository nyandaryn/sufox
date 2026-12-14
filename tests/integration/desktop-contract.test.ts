/**
 * The desktop app forwards a fixed list of method names to the broker. That list lives in Rust; this test
 * keeps it equal to what the broker's admin channel actually serves, so a new admin method is a deliberate
 * decision in both places and a removed one does not linger in the UI.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';

const ROOT = join(import.meta.dir, '..', '..');
const rust = readFileSync(join(ROOT, 'apps/desktop/src-tauri/src/main.rs'), 'utf8');

function rustList(name: string): string[] {
  const m = new RegExp(`const ${name}: &\\[&str\\] = &\\[([^\\]]*)\\]`).exec(rust);
  if (!m) throw new Error(`${name} not found in main.rs`);
  return [...(m[1] as string).matchAll(/"([^"]+)"/g)].map((x) => x[1] as string);
}

describe('desktop app contract', () => {
  let d: TestDaemon;
  beforeAll(async () => {
    d = await startTestDaemon({});
  });
  afterAll(() => d.stop());

  test('the Rust allowlist equals the methods of the admin channel', async () => {
    const admin = await d.admin();
    const hello = await admin.call<{ methods: string[] }>('admin.hello', {});
    expect(rustList('ADMIN_METHODS').sort()).toEqual([...hello.methods].sort());
  });

  test('the allowlist holds nothing that reads a secret back', () => {
    for (const m of rustList('ADMIN_METHODS')) expect(m).not.toMatch(/secret|password|reveal|export|credentials\.get/i);
  });

  test('the app and the broker refuse the same injection variables', () => {
    const platform = readFileSync(join(ROOT, 'packages/platform/src/desktop.ts'), 'utf8');
    const m = /const INJECTION_VARS = \[([^\]]*)\]/.exec(platform);
    const broker = [...(m?.[1] ?? '').matchAll(/'([^']+)'/g)].map((x) => x[1] as string);
    expect(rustList('INJECTION_VARS').sort()).toEqual(broker.sort());
  });

  test('the page gets no Tauri API beyond events', () => {
    const cap = JSON.parse(readFileSync(join(ROOT, 'apps/desktop/src-tauri/capabilities/main.json'), 'utf8')) as { permissions: string[] };
    expect(cap.permissions.sort()).toEqual(['core:event:allow-listen', 'core:event:allow-unlisten']);
    const conf = JSON.parse(readFileSync(join(ROOT, 'apps/desktop/src-tauri/tauri.conf.json'), 'utf8')) as { app: { withGlobalTauri: boolean; security: { csp: string } } };
    expect(conf.app.withGlobalTauri).toBe(false);
    expect(conf.app.security.csp).toContain("script-src 'self'");
    expect(conf.app.security.csp).not.toContain('unsafe-eval');
    expect(conf.app.security.csp).not.toMatch(/connect-src[^;]*https?:\/\/(?!ipc\.localhost)/);
  });
});
