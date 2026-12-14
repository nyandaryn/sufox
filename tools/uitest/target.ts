/**
 * Host side of the desktop UI test: starts a throwaway SSH target container and writes what the broker
 * needs to reach it into <workdir>/target.json. The container keeps running; remove it with the printed name.
 *   bun tools/uitest/target.ts <workdir>
 */
import { chmodSync, copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { startTarget } from '../../tests/helpers/target.ts';

const work = process.argv[2];
if (!work) throw new Error('usage: target.ts <workdir>');
mkdirSync(work, { recursive: true });
const t = await startTarget('debian');
const key = join(work, 'id_target');
copyFileSync(t.keyFile, key);
chmodSync(key, 0o600);
writeFileSync(join(work, 'target.json'), JSON.stringify({ name: t.name, port: t.port, password: t.password, keyFile: '/work/id_target' }, null, 2), { mode: 0o600 });
console.log(t.name);
// The container outlives this script on purpose.
process.exit(0);
