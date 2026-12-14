/**
 * Discovery: which concrete host aliases does the user's OpenSSH configuration define?
 *
 * This reads files only. It never runs `ssh`, never evaluates `Match`, and it is not used to decide how
 * to connect: a wildcard pattern is a rule, not a server, and the effective settings of an alias come from
 * `ssh -G` (see `effective.ts`) and are frozen when a human registers the host.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';

export interface DiscoveredAlias {
  alias: string;
  file: string;
  line: number;
}

export interface DiscoveryNote {
  kind: 'match-exec' | 'proxy-command' | 'local-command' | 'known-hosts-command' | 'unreadable-include' | 'include-depth';
  file: string;
  line: number;
  text: string;
}

export interface Discovery {
  aliases: DiscoveredAlias[];
  /** Patterns that are rules rather than servers (`*`, `?`, negations). */
  patterns: string[];
  notes: DiscoveryNote[];
  files: string[];
}

/** Splits a config line into keyword and arguments, honouring double quotes and `key=value`. */
export function splitConfigLine(raw: string): { keyword: string; args: string[] } | null {
  const line = raw.replace(/^\s+/, '');
  if (line === '' || line.startsWith('#')) return null;
  const m = /^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)$/.exec(line);
  if (!m) return { keyword: line.trim().toLowerCase(), args: [] };
  const keyword = (m[1] as string).toLowerCase();
  const rest = m[2] as string;
  const args: string[] = [];
  let cur = '';
  let inQuotes = false;
  let has = false;
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i] as string;
    if (ch === '"') {
      inQuotes = !inQuotes;
      has = true;
    } else if (!inQuotes && /\s/.test(ch)) {
      if (has) args.push(cur);
      cur = '';
      has = false;
    } else if (!inQuotes && ch === '#' && !has) {
      break;
    } else {
      cur += ch;
      has = true;
    }
  }
  if (has) args.push(cur);
  return { keyword, args };
}

export function isConcreteAlias(pattern: string): boolean {
  return pattern.length > 0 && !pattern.startsWith('!') && !/[*?]/.test(pattern);
}

function expandInclude(arg: string, baseDir: string, home: string): string[] {
  let p = arg;
  if (p === '~') p = home;
  else if (p.startsWith('~/')) p = join(home, p.slice(2));
  if (!isAbsolute(p)) p = join(baseDir, p);
  if (!/[*?[]/.test(p)) return [p];
  try {
    const dir = dirname(p);
    // Only the last path component may carry a glob here; that covers `config.d/*`.
    if (/[*?[]/.test(dir)) return [];
    const glob = new Bun.Glob(p.slice(dir.length + 1));
    return [...glob.scanSync({ cwd: dir, onlyFiles: true, dot: true })].sort().map((f) => join(dir, f));
  } catch {
    return [];
  }
}

export interface DiscoverOptions {
  /** Defaults to `~/.ssh/config`. */
  configFile?: string;
  home?: string;
}

export function discoverAliases(opts: DiscoverOptions = {}): Discovery {
  const home = opts.home ?? homedir();
  const root = opts.configFile ?? join(home, '.ssh', 'config');
  const includeBase = join(home, '.ssh');
  const result: Discovery = { aliases: [], patterns: [], notes: [], files: [] };
  const seenAliases = new Set<string>();
  const seenFiles = new Set<string>();

  const parseFile = (file: string, depth: number, from?: { file: string; line: number }) => {
    const abs = resolve(file);
    if (seenFiles.has(abs)) return;
    if (depth > 16) {
      result.notes.push({ kind: 'include-depth', file: from?.file ?? abs, line: from?.line ?? 0, text: abs });
      return;
    }
    let text: string;
    try {
      if (!existsSync(abs) || !statSync(abs).isFile()) return;
      text = readFileSync(abs, 'utf8');
    } catch {
      result.notes.push({ kind: 'unreadable-include', file: from?.file ?? abs, line: from?.line ?? 0, text: abs });
      return;
    }
    seenFiles.add(abs);
    result.files.push(abs);
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const parsed = splitConfigLine(lines[i] as string);
      if (!parsed) continue;
      const { keyword, args } = parsed;
      const at = { file: abs, line: i + 1 };
      switch (keyword) {
        case 'host':
          for (const pattern of args) {
            if (isConcreteAlias(pattern)) {
              if (!seenAliases.has(pattern)) {
                seenAliases.add(pattern);
                result.aliases.push({ alias: pattern, ...at });
              }
            } else if (!result.patterns.includes(pattern)) {
              result.patterns.push(pattern);
            }
          }
          break;
        case 'match':
          if (args.some((a) => a.toLowerCase() === 'exec')) {
            result.notes.push({ kind: 'match-exec', ...at, text: (lines[i] as string).trim() });
          }
          break;
        case 'include':
          for (const arg of args) {
            for (const inc of expandInclude(arg, includeBase, home)) parseFile(inc, depth + 1, at);
          }
          break;
        case 'proxycommand':
          if (args.join(' ').toLowerCase() !== 'none') {
            result.notes.push({ kind: 'proxy-command', ...at, text: (lines[i] as string).trim() });
          }
          break;
        case 'localcommand':
          result.notes.push({ kind: 'local-command', ...at, text: (lines[i] as string).trim() });
          break;
        case 'knownhostscommand':
          result.notes.push({ kind: 'known-hosts-command', ...at, text: (lines[i] as string).trim() });
          break;
        default:
          break;
      }
    }
  };

  parseFile(root, 0);
  return result;
}
