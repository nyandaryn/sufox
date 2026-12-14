/** A minimal MCP client over stdio (newline-delimited JSON-RPC), enough to drive `sufox mcp` in tests. */
import { join } from 'node:path';

export const CLI = join(import.meta.dir, '..', '..', 'apps', 'cli', 'src', 'main.ts');

export interface McpToolResult {
  content: { type: string; text: string }[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

export async function startMcp(env: Record<string, string>) {
  const proc = Bun.spawn([process.execPath, CLI, 'mcp'], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe', env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', ...env } });
  const pending = new Map<number, (v: { result?: unknown; error?: unknown }) => void>();
  let nextId = 1;
  let buffer = '';
  void (async () => {
    const decoder = new TextDecoder();
    for await (const chunk of proc.stdout) {
      buffer += decoder.decode(chunk, { stream: true });
      for (let i = buffer.indexOf('\n'); i >= 0; i = buffer.indexOf('\n')) {
        const line = buffer.slice(0, i).trim();
        buffer = buffer.slice(i + 1);
        if (!line) continue;
        const msg = JSON.parse(line) as { id?: number; result?: unknown; error?: unknown };
        if (typeof msg.id === 'number') pending.get(msg.id)?.(msg);
      }
    }
  })();
  const send = (obj: unknown) => {
    proc.stdin.write(`${JSON.stringify(obj)}\n`);
    proc.stdin.flush();
  };
  const request = <T>(method: string, params: unknown): Promise<T> =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => reject(new Error(`MCP ${method} timed out`)), 60_000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        pending.delete(id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result as T);
      });
      send({ jsonrpc: '2.0', id, method, params });
    });
  const init = await request<{ serverInfo: { name: string } }>('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test-client', version: '0' } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  return {
    serverInfo: init.serverInfo,
    listTools: async () => (await request<{ tools: { name: string; description?: string; inputSchema: unknown }[] }>('tools/list', {})).tools,
    call: (name: string, args: Record<string, unknown>) => request<McpToolResult>('tools/call', { name, arguments: args }),
    stop() {
      proc.kill();
    },
  };
}

export async function runCli(args: string[], env: Record<string, string>, stdin?: string): Promise<{ code: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn([process.execPath, CLI, ...args], {
    stdin: stdin === undefined ? 'ignore' : new TextEncoder().encode(stdin),
    stdout: 'pipe',
    stderr: 'pipe',
    env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', ...env },
  });
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { code, stdout, stderr };
}
