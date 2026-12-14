/**
 * Runs inside the UI test container before the real broker starts: registers the target as two servers
 * (one staging, one production) and stores its sudo password in the container's keyring. This is the part
 * a person does in the desktop app; here it goes through the broker's own code so the screens under test
 * have something to show.
 */
import { readFileSync } from 'node:fs';
import { startDaemon } from '@sufox/daemon';
import { resolvePaths } from '@sufox/platform';

const target = JSON.parse(readFileSync('/work/target.json', 'utf8')) as { port: number; password: string; keyFile: string };
const env = { SUFOX_HOME: process.env.SUFOX_HOME as string, XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR, DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS };
const d = await startDaemon({ env, paths: resolvePaths(env), uiBinary: null, spawnUi: false, desktopNotifications: false, log: () => {} });
const ctx = { channel: 'desktop' as const, pid: process.pid, exe: process.execPath };
const seen = await d.broker.adminInspect({ hostname: '127.0.0.1', port: target.port });
if (seen.keys.length === 0) throw new Error(`no host key: ${seen.scanError}`);
for (const [alias, environment] of [
  ['web-1', 'staging'],
  ['prod-db', 'production'],
] as const) {
  const h = await d.broker.adminRegisterHost(
    {
      alias,
      environment,
      hostname: '127.0.0.1',
      port: target.port,
      sshUser: 'deploy',
      identityFiles: [target.keyFile],
      identityAgent: 'none',
      hostKeys: seen.keys.map((k) => ({ type: k.type, key: k.key, fingerprint: k.fingerprint })),
    },
    ctx,
  );
  await d.broker.adminSetCredential(h.id, 'keychain', target.password, ctx);
  const test = await d.broker.adminTestCredential(h.id, ctx);
  console.log(alias, test.ok ? 'credential ok' : `credential failed: ${test.error?.message}`);
}
await d.stop();
