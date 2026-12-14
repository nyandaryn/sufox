/**
 * Server-side setup texts for the two modes that keep no password (spec §7.1).
 *
 * Sufox has no root on a server before these are installed. The owner either reads the script and runs it
 * as root by hand, or presses "Set up the server" and gives their own admin login for that one run.
 *
 * Both scripts give Sufox an account of its own. They refuse to take over root or an account that already
 * has other SSH keys: replacing those keys would lock the owner out of their own login.
 */
import { SufoxError } from '@sufox/shared';

const SAFE_ARG = /^[A-Za-z0-9_@%+=:,./-]+$/;

/** Restricted actions must be expressible in sudoers exactly: absolute command, plain arguments, no wildcards. */
export function checkRestrictedAction(argv: readonly string[]): void {
  const cmd = argv[0] ?? '';
  if (!/^\/[A-Za-z0-9_+./-]+$/.test(cmd) || cmd.includes('..')) {
    throw new SufoxError('INVALID_REQUEST', `restricted actions need an absolute command path (got "${cmd.slice(0, 60)}")`);
  }
  for (const a of argv.slice(1)) {
    if (!SAFE_ARG.test(a)) {
      throw new SufoxError('INVALID_REQUEST', 'restricted actions take plain arguments only (letters, digits and _@%+=:,./-), so the sudoers rule can match them exactly');
    }
  }
}

const sudoersArg = (a: string) => a.replace(/([,:=\\])/g, '\\$1');

export function sudoersRule(user: string, actions: readonly (readonly string[])[]): string {
  const lines = actions.map((a) => {
    const args = a.slice(1);
    // In sudoers, `""` after a command means "no arguments at all"; a bare command would allow any.
    return `${user} ALL=(root) NOPASSWD: ${a[0]} ${args.length === 0 ? '""' : args.map(sudoersArg).join(' ')}`;
  });
  return `${lines.join('\n')}\n`;
}

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export const SERVICE_USER = /^[a-z_][a-z0-9_-]{0,30}$/;

function checkServiceUser(user: string): void {
  if (!SERVICE_USER.test(user)) throw new SufoxError('INVALID_REQUEST', 'the account name for Sufox must be lowercase letters, digits, "-" or "_"');
  if (user === 'root') throw new SufoxError('INVALID_REQUEST', 'Sufox needs an account of its own on the server, not root');
}

/** Creates the account, or accepts an existing one only if it is not root and holds no keys but Sufox's. */
function accountBlock(key: string | null): string {
  const blob = key?.split(/\s+/)[1] ?? '';
  return `if id "$U" >/dev/null 2>&1; then
  [ "$(id -u "$U")" != 0 ] || { echo "refusing to use root as the Sufox account" >&2; exit 1; }
  H=$(getent passwd "$U" | cut -d: -f6)
  if [ -s "$H/.ssh/authorized_keys" ] && grep -v '^[[:space:]]*$' "$H/.ssh/authorized_keys" | grep -v '^[[:space:]]*#' | grep -qvF -- ${shq(blob || 'no-sufox-key')}; then
    echo "the account $U already has other SSH keys. Sufox needs an account of its own: choose another account name." >&2
    exit 1
  fi
else
  useradd --create-home --shell /bin/sh "$U" 2>/dev/null || adduser -D -s /bin/sh "$U"
  # No usable password, but not "locked": sshd refuses key logins for locked accounts when PAM is off.
  usermod -p '*' "$U" 2>/dev/null || sed -i "s/^$U:[^:]*:/$U:*:/" /etc/shadow
fi
`;
}

export interface RestrictedSetupInput {
  alias: string;
  user: string;
  publicKey: string | null;
  actions: readonly (readonly string[])[];
}

export function restrictedSetupScript(i: RestrictedSetupInput): string {
  for (const a of i.actions) checkRestrictedAction(a);
  checkServiceUser(i.user);
  const rule = sudoersRule(i.user, i.actions);
  const key = i.publicKey?.trim() ?? null;
  return `#!/bin/sh
# Sufox Restricted Access Mode for "${i.alias}".
# Review, then run as root on the server. It:
#   - creates the account "${i.user}" if it does not exist (no password, key login only);
${key ? `#   - lets Sufox's dedicated key log in as it (no forwarding, no terminal);\n` : ''}#   - allows exactly the commands below through sudo without a password, and nothing else.
# To undo: rm /etc/sudoers.d/sufox-${i.user}; userdel -r ${i.user}
set -eu
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
U=${shq(i.user)}
${accountBlock(key)}${
  key
    ? `H=$(getent passwd "$U" | cut -d: -f6)
install -d -m 700 -o "$U" -g "$(id -gn "$U")" "$H/.ssh"
printf '%s\\n' ${shq(`restrict ${key}`)} > "$H/.ssh/authorized_keys"
chown "$U:$(id -gn "$U")" "$H/.ssh/authorized_keys"
chmod 600 "$H/.ssh/authorized_keys"
`
    : ''
}T=$(mktemp)
cat > "$T" <<'SUFOX_SUDOERS'
# Managed by Sufox Restricted Access Mode. Exact commands only.
${rule}SUFOX_SUDOERS
visudo -cf "$T"
install -m 440 -o root -g root "$T" "/etc/sudoers.d/sufox-$U"
rm -f "$T"
echo "Sufox restricted access for $U is installed:"
sudo -l -U "$U" | sed -n '/may run/,$p'
`;
}

export interface RemoteSetupInput {
  alias: string;
  user: string;
  audience: string;
  gatePath: string;
  publicKey: string | null;
  signingKey: { keyId: string; publicKey: string };
  /** SHA-256 of the gate program Sufox uploaded; the script installs nothing else. */
  gateSha256?: string;
}

export function remoteSetupScript(i: RemoteSetupInput): string {
  checkServiceUser(i.user);
  const config = JSON.stringify(
    {
      audience: i.audience,
      trustedKeys: { [i.signingKey.keyId]: i.signingKey.publicKey },
      policy: { runAs: ['root'], denyInterpreters: true, commands: null, maxTimeoutSec: 3600 },
    },
    null,
    2,
  );
  const key = i.publicKey?.trim() ?? null;
  return `#!/bin/sh
# Sufox Remote for "${i.alias}" (audience "${i.audience}").
# Review, then run as root on the server with the sufox-remote program next to this script
# (or its path as the first argument). It:
#   - installs the gate at ${i.gatePath} (root-owned);
#   - trusts grants signed by this Sufox installation only (key ${i.signingKey.keyId});
#   - creates the account "${i.user}" whose key can start the gate and nothing else;
#   - lets that account run the gate as root. The gate runs a command only for a valid, unexpired,
#     unused grant addressed to this server that also passes /etc/sufox-remote/config.json.
# To undo: rm -r /etc/sufox-remote /var/lib/sufox-remote ${i.gatePath} /etc/sudoers.d/sufox-remote; userdel -r ${i.user}
set -eu
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
SRC=\${1:-./sufox-remote}
[ -f "$SRC" ] || { echo "sufox-remote not found: copy it next to this script" >&2; exit 1; }
U=${shq(i.user)}
G=${shq(i.gatePath)}
install -m 755 -o root -g root "$SRC" "$G.new"
${
  i.gateSha256
    ? `[ "$(sha256sum "$G.new" | cut -d' ' -f1)" = ${shq(i.gateSha256)} ] || { rm -f "$G.new"; echo "the uploaded program is not the one Sufox sent" >&2; exit 1; }
`
    : ''
}"$G.new" version >/dev/null 2>&1 || {
  rm -f "$G.new"
  echo "sufox-remote cannot start on this server: wrong platform or a missing system library (on Alpine: apk add libstdc++ libgcc). Nothing was changed." >&2
  exit 1
}
mv -f "$G.new" "$G"
install -d -m 755 -o root -g root /etc/sufox-remote
install -d -m 700 -o root -g root /var/lib/sufox-remote
if [ ! -f /etc/sufox-remote/config.json ]; then
  cat > /etc/sufox-remote/config.json <<'SUFOX_CONFIG'
${config}
SUFOX_CONFIG
  chmod 644 /etc/sufox-remote/config.json
elif ! grep -qF ${shq(`"${i.signingKey.keyId}"`)} /etc/sufox-remote/config.json; then
  echo "/etc/sufox-remote/config.json exists and does not trust this Sufox. Add to trustedKeys, then run again:" >&2
  echo '  "${i.signingKey.keyId}": "${i.signingKey.publicKey}"' >&2
  exit 1
fi
${accountBlock(key)}${
  key
    ? `H=$(getent passwd "$U" | cut -d: -f6)
install -d -m 700 -o "$U" -g "$(id -gn "$U")" "$H/.ssh"
printf '%s\\n' ${shq(`restrict,command="${i.gatePath} exec" ${key}`)} > "$H/.ssh/authorized_keys"
chown "$U:$(id -gn "$U")" "$H/.ssh/authorized_keys"
chmod 600 "$H/.ssh/authorized_keys"
`
    : ''
}T=$(mktemp)
printf '%s\\n' "Defaults!${i.gatePath} env_reset, !setenv" "$U ALL=(root) NOPASSWD: ${i.gatePath} run" > "$T"
visudo -cf "$T"
install -m 440 -o root -g root "$T" /etc/sudoers.d/sufox-remote
rm -f "$T"
${shq(i.gatePath)} check
`;
}
