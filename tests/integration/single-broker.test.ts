/** One broker per state directory: a second start is refused before it touches anything of the first. */
import { afterAll, describe, expect, test } from 'bun:test';
import { startDaemon } from '@sufox/daemon';
import { resolvePaths } from '@sufox/platform';
import { MemoryVault } from '@sufox/vault';
import { startTestDaemon, type TestDaemon } from '../helpers/daemon.ts';

describe('a second broker for the same user', () => {
  let d: TestDaemon;
  afterAll(async () => d?.stop());

  test('is refused, and the first one keeps its requests and an intact audit log', async () => {
    d = await startTestDaemon({});
    const admin = await d.admin();
    const before = await admin.call<{ events: number }>('audit.verify', {});
    const second = startDaemon({ env: d.env, paths: resolvePaths(d.env), uiBinary: null, spawnUi: false, desktopNotifications: false, keychain: new MemoryVault('keychain') });
    await expect(second).rejects.toMatchObject({ code: 'BROKER_UNAVAILABLE' });
    const after = await admin.call<{ ok: boolean; events: number }>('audit.verify', {});
    expect(after).toMatchObject({ ok: true, events: before.events });
    // The first broker still answers.
    expect(await admin.call('hosts.list', {})).toEqual([]);
  });

  test('after the first one stops, a new one starts', async () => {
    await d.stop();
    const again = await startDaemon({ env: d.env, paths: resolvePaths(d.env), uiBinary: null, spawnUi: false, desktopNotifications: false, keychain: new MemoryVault('keychain') });
    await again.stop();
  });
});
