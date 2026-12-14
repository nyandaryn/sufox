export const VERSION = '0.1.0';

export const LIMITS = {
  maxArgs: 256,
  maxArgBytes: 32 * 1024,
  maxArgvBytes: 96 * 1024,
  maxReasonChars: 500,
  maxFileBytes: 512 * 1024,
  maxBatchItems: 20,
  /** Hard ceiling for stdout+stderr returned to an agent. */
  maxOutputBytes: 256 * 1024,
  defaultOutputBytes: 64 * 1024,
  maxTimeoutMs: 60 * 60 * 1000,
  defaultTimeoutMs: 2 * 60 * 1000,
  defaultApprovalMs: 5 * 60 * 1000,
  maxPendingPerSession: 8,
  maxPendingTotal: 32,
  requestsPerMinute: 30,
  ipcMaxLineBytes: 4 * 1024 * 1024,
  maxPermissionTtlMs: 8 * 60 * 60 * 1000,
} as const;

export const KNOWN_AGENTS: ReadonlyArray<{ match: RegExp; name: string }> = [
  { match: /^claude(-code)?$/i, name: 'Claude Code' },
  { match: /^codex(-.*)?$/i, name: 'Codex' },
  { match: /^cursor(-agent)?$/i, name: 'Cursor' },
  { match: /^(gemini|aider|opencode|goose|amp)$/i, name: '' },
];
