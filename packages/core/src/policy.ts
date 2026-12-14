/**
 * Deterministic checks every request passes before a human is asked (spec §10.3): deny by default,
 * nothing an agent sends can widen what is allowed.
 */
import { type ArgConstraint, LIMITS, SufoxError } from '@sufox/shared';
import { shellEscape } from './risk.ts';

export interface CommandCheck {
  argv: string[];
  allowInterpreters: boolean;
  /** Restricted Access Mode: the exact command lines this host allows; anything else is refused. */
  allowedActions: string[][] | null;
}

export function checkCommand(input: CommandCheck): void {
  const { argv } = input;
  const cmd = argv[0] ?? '';
  if (cmd.trim() === '') throw new SufoxError('INVALID_REQUEST', 'the command is empty');
  if (cmd.startsWith('-')) throw new SufoxError('INVALID_REQUEST', 'the command cannot start with "-"');
  if (cmd.includes('=')) throw new SufoxError('INVALID_REQUEST', 'the command cannot be an environment assignment');
  if (/\s/.test(cmd)) {
    throw new SufoxError('INVALID_REQUEST', 'the command must be one program name; pass its arguments in "args" (Sufox does not run shell command lines)');
  }
  if (cmd.includes('/') && !cmd.startsWith('/')) {
    throw new SufoxError('INVALID_REQUEST', 'the command must be a program name or an absolute path');
  }
  if (cmd.includes('..')) throw new SufoxError('INVALID_REQUEST', 'the command path cannot contain ".."');
  let total = 0;
  for (const a of argv) {
    if (a.includes('\0')) throw new SufoxError('INVALID_REQUEST', 'arguments cannot contain NUL');
    total += Buffer.byteLength(a) + 1;
  }
  if (total > LIMITS.maxArgvBytes) throw new SufoxError('INVALID_REQUEST', 'the command line is too long');

  if (input.allowedActions) {
    const ok = input.allowedActions.some((a) => a.length === argv.length && a.every((x, i) => x === argv[i]));
    if (!ok) {
      throw new SufoxError('POLICY_DENIED', 'this host is in Restricted Access Mode and the command is not one of its allowed actions');
    }
    return;
  }
  if (!input.allowInterpreters) {
    const esc = shellEscape(argv);
    if (esc) {
      throw new SufoxError('POLICY_DENIED', `${esc.why}. Sufox runs single commands with fixed arguments, not shells or interpreters. Ask for the specific command instead.`);
    }
  }
}

export function checkRunAs(runAs: string): void {
  if (!/^[a-z_][a-z0-9_.-]*\$?$/i.test(runAs) || runAs.length > 64) {
    throw new SufoxError('INVALID_REQUEST', 'invalid target user');
  }
}

/** Arguments longer than this never match a pattern (they can still match `eq` and `oneOf`). */
const MAX_PATTERN_INPUT = 256;

/**
 * Refuses shapes whose matching time can explode on a crafted argument. The engine backtracks, and the
 * argument comes from the agent, so the pattern must be cheap for every input:
 * no nested groups, no repeated groups, no stacked repetition, at most two open-ended repetitions.
 */
function checkPatternShape(pattern: string): void {
  const bad = (why: string): never => {
    throw new SufoxError('INVALID_REQUEST', `pattern ${why}`);
  };
  let depth = 0;
  let inClass = false;
  let openEnded = 0;
  let afterQuantifier = false;
  let afterGroup = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i] as string;
    if (ch === '\\') {
      i++;
      afterQuantifier = afterGroup = false;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '*' || ch === '+' || ch === '{') {
      if (afterQuantifier) bad('has stacked repetition');
      if (afterGroup) bad('repeats a group; repeat single characters or classes instead');
      if (ch === '{') {
        const end = pattern.indexOf('}', i);
        const m = end < 0 ? null : /^(\d+)(,(\d*))?$/.exec(pattern.slice(i + 1, end));
        if (!m) bad('has an invalid {…} repetition');
        const max = m?.[2] === undefined ? Number(m?.[1]) : m[3] === '' ? Number.POSITIVE_INFINITY : Number(m[3]);
        if (max > 32) openEnded++;
        i = end;
      } else openEnded++;
      afterQuantifier = true;
      afterGroup = false;
      continue;
    }
    if (ch === '?' && (afterQuantifier || afterGroup)) {
      afterQuantifier = afterGroup = false;
      continue;
    }
    afterQuantifier = afterGroup = false;
    if (ch === '[') inClass = true;
    else if (ch === '(') {
      if (++depth > 1) bad('has nested groups');
    } else if (ch === ')') {
      depth--;
      afterGroup = true;
    }
  }
  if (openEnded > 2) bad('has more than two open-ended repetitions');
}

/** Patterns are a small regular-expression subset: enough for "nginx|caddy" or "[a-z0-9-]+\.service". */
export function compilePattern(pattern: string): RegExp {
  if (pattern.length === 0 || pattern.length > 128) throw new SufoxError('INVALID_REQUEST', 'pattern length must be 1–128');
  // Constructs that reach outside the argument or are not needed: back-references, look-around, named groups, Unicode classes.
  if (/\\\d|\(\?|\\[bBkpP]/.test(pattern)) throw new SufoxError('INVALID_REQUEST', 'pattern uses an unsupported construct');
  if (/^\.[*+]$|^\(\.[*+]\)$/.test(pattern)) throw new SufoxError('INVALID_REQUEST', 'pattern matches everything');
  checkPatternShape(pattern);
  try {
    return new RegExp(`^(?:${pattern})$`, 'u');
  } catch {
    throw new SufoxError('INVALID_REQUEST', 'pattern is not a valid expression');
  }
}

export function checkConstraints(argv: readonly ArgConstraint[]): void {
  if (argv.length === 0 || argv.length > LIMITS.maxArgs) throw new SufoxError('INVALID_REQUEST', 'a permission needs 1–256 positions');
  argv.forEach((c, i) => {
    const kinds = [c.eq !== undefined, c.oneOf !== undefined, c.pattern !== undefined].filter(Boolean).length;
    if (kinds !== 1) throw new SufoxError('INVALID_REQUEST', `position ${i}: exactly one of eq, oneOf, pattern`);
    if (c.oneOf && (c.oneOf.length === 0 || c.oneOf.length > 50)) throw new SufoxError('INVALID_REQUEST', `position ${i}: oneOf needs 1–50 values`);
    if (c.pattern !== undefined) compilePattern(c.pattern);
    // The program itself is always pinned exactly: a permission never floats over commands.
    if (i === 0 && c.eq === undefined) throw new SufoxError('INVALID_REQUEST', 'the command (position 0) must be exact');
  });
}

/** Exact-length, position-by-position match. Never a prefix match (spec §10.3). */
export function matchesConstraints(constraints: readonly ArgConstraint[], argv: readonly string[]): boolean {
  if (constraints.length !== argv.length) return false;
  for (let i = 0; i < argv.length; i++) {
    const c = constraints[i] as ArgConstraint;
    const a = argv[i] as string;
    if (c.eq !== undefined) {
      if (c.eq !== a) return false;
    } else if (c.oneOf !== undefined) {
      if (!c.oneOf.includes(a)) return false;
    } else if (c.pattern !== undefined) {
      if (a.length > MAX_PATTERN_INPUT) return false;
      try {
        if (!compilePattern(c.pattern).test(a)) return false;
      } catch {
        return false;
      }
    } else return false;
  }
  return true;
}

/** Sliding-window limiter for request creation, per session (spec §12: approval fatigue). */
export class RateLimiter {
  private readonly hits = new Map<string, number[]>();
  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
  ) {}

  take(key: string, now: number): boolean {
    const list = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (list.length >= this.limit) {
      this.hits.set(key, list);
      return false;
    }
    list.push(now);
    this.hits.set(key, list);
    return true;
  }

  reset(key: string): void {
    this.hits.delete(key);
  }
}
