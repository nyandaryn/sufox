/**
 * Quoting for the one place where Sufox has to produce a shell string: the command OpenSSH hands to the
 * remote login shell.
 *
 * Single quotes are the only POSIX quoting form in which every byte is literal, so each argument becomes
 * one single-quoted word and an embedded quote is written as `'\''` (close, escaped quote, reopen).
 * This holds for sh, dash, bash, ksh, zsh and BusyBox ash. It does not hold for fish (backslash is special
 * inside its single quotes) or csh (history expansion, newlines): hosts whose login shell does not pass
 * the round-trip probe are rejected instead of being quoted "probably right".
 */
import { SufoxError } from '@sufox/shared';

export function shQuote(arg: string): string {
  if (arg.includes('\0')) throw new SufoxError('INVALID_REQUEST', 'arguments cannot contain NUL');
  return `'${arg.replaceAll("'", `'\\''`)}'`;
}

export function shJoin(argv: readonly string[]): string {
  return argv.map(shQuote).join(' ');
}

/**
 * Arguments chosen to break naive quoting. The host probe sends them through the real transport and
 * compares the bytes that arrive (see `probe.ts`).
 */
export const QUOTING_PROBE_ARGS: readonly string[] = [
  'plain',
  'two words',
  "single'quote",
  'double"quote',
  // biome-ignore lint/suspicious/noTemplateCurlyInString: a literal the remote shell must not expand
  '$HOME ${PATH} $(id) `id`',
  "back\\slash \\\\ \\n \\' end\\",
  'semi;colon & pipe | redirect > < !history',
  'glob * ? [a-z] ~ {a,b}',
  'line\nbreak\ttab',
  '#comment',
  '-n',
  '',
  'юнікод ✓',
];
