/**
 * Storage rules for untrusted text (commands, reasons, output): what is removed before it is kept.
 * Display rules live in display.ts.
 */
export * from './display.ts';

const SECRET_FLAG = /^(--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|apikey|auth|authorization|private[-_]?key|access[-_]?key|client[-_]?secret|bearer)(?:[-_][a-z0-9]+)*)(=|:)(.+)$/i;
const SECRET_FLAG_BARE = /^--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|apikey|auth|authorization|private[-_]?key|access[-_]?key|client[-_]?secret|bearer)(?:[-_][a-z0-9]+)*$/i;
const SECRET_ENV = /^([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|TOKEN|SECRET|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?))=(.+)$/i;
const URL_CREDENTIALS = /^([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+):([^@\s/]+)@/i;
const AUTH_HEADER = /^(authorization\s*:\s*(?:bearer|basic|token)?\s*)(\S.*)$/i;
const KNOWN_TOKEN =
  /^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}|arx_[A-Za-z0-9_-]{43})$/;

/** Programs whose short options carry a password: `mysql -pSECRET`, `redis-cli -a SECRET`, `curl -u user:SECRET`. */
const ATTACHED_PASSWORD: Record<string, RegExp> = {
  mysql: /^-p(.+)$/,
  mariadb: /^-p(.+)$/,
  mysqldump: /^-p(.+)$/,
  'mariadb-dump': /^-p(.+)$/,
  mysqladmin: /^-p(.+)$/,
  'mariadb-admin': /^-p(.+)$/,
};
const NEXT_IS_PASSWORD: Record<string, ReadonlySet<string>> = {
  'redis-cli': new Set(['-a', '--pass']),
  sshpass: new Set(['-p']),
  curl: new Set(['-u', '--user', '--proxy-user', '-U', '-H', '--header']),
  wget: new Set(['--password', '--http-password', '--ftp-password', '--header']),
};
const INLINE_SECRET = /\b((?:password|passwd|pwd|token|secret|api[-_]?key|apikey|private[-_]?key|access[-_]?key)\s*[=:]\s*)(\S+)/gi;

export const REDACTED = '[redacted]';

/**
 * Best-effort removal of secrets from an argv before it is stored in the audit log or listed later.
 * The approval dialog always shows the real arguments; this is only for what is kept afterwards.
 */
export function redactArgv(argv: readonly string[]): { argv: string[]; redacted: boolean } {
  const out: string[] = [];
  let redacted = false;
  let hideNext = false;
  const program = (argv[0] ?? '').split('/').pop() ?? '';
  const attached = ATTACHED_PASSWORD[program];
  const nextIsPassword = NEXT_IS_PASSWORD[program];
  for (const [i, arg] of argv.entries()) {
    if (hideNext) {
      hideNext = false;
      // `curl -u user:SECRET` keeps the user name; a header keeps its name.
      const userPass = /^([^:\s]+):(.+)$/.exec(arg);
      const header = AUTH_HEADER.exec(arg);
      if (program === 'curl' || program === 'wget') {
        if (header) {
          out.push(`${header[1]}${REDACTED}`);
          redacted = true;
        } else if (/^(-H|--header)$/.test(argv[i - 1] ?? '')) {
          out.push(/^(cookie|x-[a-z-]*(?:token|key|auth)[a-z-]*|proxy-authorization)\s*:/i.test(arg) ? `${arg.slice(0, arg.indexOf(':') + 1)} ${REDACTED}` : arg);
          redacted ||= out[out.length - 1] !== arg;
        } else if (userPass) {
          out.push(`${userPass[1]}:${REDACTED}`);
          redacted = true;
        } else out.push(arg);
        continue;
      }
      out.push(REDACTED);
      redacted = true;
      continue;
    }
    if (i > 0 && attached) {
      const a = attached.exec(arg);
      if (a) {
        out.push(`${arg.slice(0, arg.length - (a[1] as string).length)}${REDACTED}`);
        redacted = true;
        continue;
      }
    }
    if (i > 0 && nextIsPassword?.has(arg)) {
      out.push(arg);
      hideNext = true;
      continue;
    }
    let m = SECRET_FLAG.exec(arg);
    if (m) {
      out.push(`${m[1]}${m[2]}${REDACTED}`);
      redacted = true;
      continue;
    }
    if (SECRET_FLAG_BARE.test(arg)) {
      out.push(arg);
      hideNext = true;
      continue;
    }
    m = SECRET_ENV.exec(arg);
    if (m) {
      out.push(`${m[1]}=${REDACTED}`);
      redacted = true;
      continue;
    }
    m = URL_CREDENTIALS.exec(arg);
    if (m) {
      out.push(arg.replace(URL_CREDENTIALS, `$1:${REDACTED}@`));
      redacted = true;
      continue;
    }
    m = AUTH_HEADER.exec(arg);
    if (m) {
      out.push(`${m[1]}${REDACTED}`);
      redacted = true;
      continue;
    }
    if (KNOWN_TOKEN.test(arg)) {
      out.push(REDACTED);
      redacted = true;
      continue;
    }
    out.push(arg);
  }
  return { argv: out, redacted };
}

/** Free text (reasons) with obvious tokens removed. */
export function redactText(text: string): string {
  return text
    .split(/(\s+)/)
    .map((w) => (KNOWN_TOKEN.test(w) ? REDACTED : w.replace(URL_CREDENTIALS, `$1:${REDACTED}@`)))
    .join('')
    .replace(INLINE_SECRET, `$1${REDACTED}`);
}

/**
 * Removes every occurrence of a known secret from output, also in common encodings.
 * A second line of defence only (spec §7.2): the transport must keep the secret out of the output anyway.
 */
export function scrubSecret(text: string, secret: string): string {
  if (!secret || secret.length < 4) return text;
  const forms = new Set<string>([secret]);
  try {
    const bytes = new TextEncoder().encode(secret);
    forms.add(Buffer.from(bytes).toString('base64'));
    forms.add(Buffer.from(bytes).toString('base64').replace(/=+$/, ''));
    forms.add(Buffer.from(bytes).toString('hex'));
    forms.add(encodeURIComponent(secret));
  } catch {
    // keep the plain form only
  }
  let out = text;
  for (const f of forms) if (f.length >= 4) out = out.split(f).join(REDACTED);
  return out;
}
