/**
 * How untrusted text (commands, reasons) is shown to a human. Nothing here interprets the text: the goal
 * is that a person sees exactly what will run. No runtime dependencies: the desktop UI imports this file
 * directly, so the dialog and the broker render a command with the same code.
 */

const ESC_MAP: Record<string, string> = {
  '\n': '\\n',
  '\r': '\\r',
  '\t': '\\t',
  '\u001b': '\\e',
  '\\': '\\\\',
};

/**
 * Makes control and invisible characters visible. Covers C0/C1 controls (terminal escapes), bidi
 * overrides and zero-width characters that could hide or reorder a part of a command.
 */
export function visible(text: string): string {
  let out = '';
  for (const ch of text) {
    const cp = ch.codePointAt(0) as number;
    const mapped = ESC_MAP[ch];
    if (mapped !== undefined) out += mapped;
    else if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) out += `\\x${cp.toString(16).padStart(2, '0')}`;
    else if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2069) || cp === 0xfeff || cp === 0x00ad) {
      out += `\\u{${cp.toString(16)}}`;
    } else out += ch;
  }
  return out;
}

/** Whether an argument needs quoting to be read unambiguously in a displayed command line. */
function needsQuotes(arg: string): boolean {
  return arg === '' || !/^[A-Za-z0-9_@%+=:,./-]+$/.test(arg);
}

/** One argument as shown to a human: quoted when needed, with invisible characters spelled out. */
export function displayArg(arg: string): string {
  const v = visible(arg);
  if (!needsQuotes(arg)) return v;
  return `'${v.replaceAll("'", "\\'")}'`;
}

/** A command line for display only. Never executed: the executor works from the argv array. */
export function displayCommand(argv: readonly string[]): string {
  return argv.map(displayArg).join(' ');
}

/** Removes control characters from free text shown in lists (reasons, labels). */
export function plainText(text: string, max = 500): string {
  const v = visible(text.normalize('NFC'));
  return v.length > max ? `${v.slice(0, max)}…` : v;
}
