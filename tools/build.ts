/**
 * Builds the release binaries into dist/:
 *   sufox          broker + CLI + MCP adapter (this machine's platform)
 *   sufox-remote   the server-side gate, for Linux x64 and arm64 (glibc and musl)
 *
 * Both are compiled without automatic loading of `.env` and `bunfig.toml`: a file in the current
 * directory must never be able to add code to a broker, and even less to a gate that runs as root.
 */
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dir, '..');
const dist = join(root, 'dist');
mkdirSync(dist, { recursive: true });

async function compile(entry: string, outfile: string, target?: string): Promise<void> {
  const res = await Bun.build({
    entrypoints: [join(root, entry)],
    minify: false,
    sourcemap: 'none',
    compile: {
      outfile,
      autoloadDotenv: false,
      autoloadBunfig: false,
      ...(target ? { target: target as never } : {}),
    },
  });
  if (!res.success) {
    for (const log of res.logs) console.error(log);
    throw new Error(`build failed: ${entry}`);
  }
  console.log(`built ${outfile}`);
}

const only = process.argv[2];
if (!only || only === 'sufox') await compile('apps/cli/src/main.ts', join(dist, 'sufox'));
if (!only || only === 'remote') {
  for (const [target, name] of [
    ['bun-linux-x64', 'sufox-remote-linux-x64'],
    ['bun-linux-x64-musl', 'sufox-remote-linux-x64-musl'],
    ['bun-linux-arm64', 'sufox-remote-linux-arm64'],
    ['bun-linux-arm64-musl', 'sufox-remote-linux-arm64-musl'],
  ] as const) {
    if (only === 'remote' && process.argv[3] && process.argv[3] !== target) continue;
    await compile('apps/remote/src/main.ts', join(dist, name), target);
  }
}
