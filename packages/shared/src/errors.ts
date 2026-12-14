/**
 * Stable error contract shared by the broker, the CLI and the MCP adapter.
 * Codes are part of the public interface: agents branch on them, so they are never renamed.
 */
export const ERROR_CODES = [
  'INVALID_REQUEST',
  'NOT_FOUND',
  'FORBIDDEN',
  'RATE_LIMITED',
  'POLICY_DENIED',
  'BROKER_LOCKED',
  'BROKER_UNAVAILABLE',
  'APPROVAL_DENIED',
  'APPROVAL_TIMEOUT',
  'CANCELLED',
  'HOST_NOT_FOUND',
  'HOST_DISABLED',
  'HOST_NOT_VERIFIED',
  'HOST_IDENTITY_CHANGED',
  'HOST_KEY_MISMATCH',
  'SSH_FAILED',
  'VAULT_LOCKED',
  'VAULT_UNAVAILABLE',
  'CREDENTIAL_MISSING',
  'AUTH_FAILED',
  'SUDO_NOT_PERMITTED',
  'UNSUPPORTED_CONFIGURATION',
  'EXECUTION_TIMEOUT',
  'EXECUTION_UNKNOWN',
  'FILE_CHANGED',
  'OS_AUTH_FAILED',
  'OS_AUTH_UNAVAILABLE',
  'GRANT_REJECTED',
  'INTERNAL',
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

export interface ErrorBody {
  code: ErrorCode;
  message: string;
  /** Sanitized, never contains secrets or authentication transcripts. */
  details?: Record<string, unknown>;
}

export class SufoxError extends Error {
  readonly code: ErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(code: ErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = 'SufoxError';
    this.code = code;
    if (details) this.details = details;
  }

  toBody(): ErrorBody {
    return this.details ? { code: this.code, message: this.message, details: this.details } : { code: this.code, message: this.message };
  }

  static from(body: ErrorBody): SufoxError {
    return new SufoxError(body.code, body.message, body.details);
  }
}

/**
 * Turns anything thrown into an error body that is safe to hand to an agent: unknown errors lose their
 * message and stack, because an exception raised near the vault or the executor may carry a secret.
 */
export function toErrorBody(e: unknown): ErrorBody {
  if (e instanceof SufoxError) return e.toBody();
  return { code: 'INTERNAL', message: 'internal error' };
}

/** Process exit codes of the CLI. Stable; documented in README. */
export const EXIT = {
  OK: 0,
  /** The remote command ran and returned a non-zero status: the CLI exits with that status when it fits. */
  USAGE: 64,
  DENIED: 65,
  TIMEOUT: 66,
  UNAVAILABLE: 69,
  INTERNAL: 70,
  PENDING: 75,
  UNKNOWN_OUTCOME: 76,
  CONFIG: 78,
} as const;

export function exitCodeFor(code: ErrorCode): number {
  switch (code) {
    case 'INVALID_REQUEST':
      return EXIT.USAGE;
    case 'APPROVAL_DENIED':
    case 'POLICY_DENIED':
    case 'FORBIDDEN':
    case 'CANCELLED':
    case 'RATE_LIMITED':
    case 'OS_AUTH_FAILED':
    case 'GRANT_REJECTED':
      return EXIT.DENIED;
    case 'APPROVAL_TIMEOUT':
    case 'EXECUTION_TIMEOUT':
      return EXIT.TIMEOUT;
    case 'EXECUTION_UNKNOWN':
      return EXIT.UNKNOWN_OUTCOME;
    case 'BROKER_UNAVAILABLE':
    case 'BROKER_LOCKED':
    case 'VAULT_LOCKED':
    case 'VAULT_UNAVAILABLE':
    case 'SSH_FAILED':
    case 'OS_AUTH_UNAVAILABLE':
      return EXIT.UNAVAILABLE;
    case 'HOST_NOT_FOUND':
    case 'NOT_FOUND':
    case 'HOST_DISABLED':
    case 'HOST_NOT_VERIFIED':
    case 'HOST_IDENTITY_CHANGED':
    case 'HOST_KEY_MISMATCH':
    case 'CREDENTIAL_MISSING':
    case 'AUTH_FAILED':
    case 'SUDO_NOT_PERMITTED':
    case 'UNSUPPORTED_CONFIGURATION':
    case 'FILE_CHANGED':
      return EXIT.CONFIG;
    default:
      return EXIT.INTERNAL;
  }
}
