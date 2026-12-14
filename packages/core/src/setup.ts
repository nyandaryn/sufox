/**
 * Server-side setup texts for the two modes that keep no password (spec §7.1).
 *
 * Sufox never runs these itself: it has no root on the server before they are installed. They are shown
 * to the owner, who reviews and runs them as root on the server.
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

export interface RestrictedSetupInput {
  alias: string;
  user: string;
  publicKey: string | null;
  actions: readonly (readonly string[])[];
}

export function restrictedSetupScript(i: RestrictedSetupInput): string {
  for (const a of i.actions) checkRestrictedAction(a);
  if (!/^[a-z_][a-z0-9_-]*$/.test(i.user)) throw new SufoxError('INVALID_REQUEST', 'the SSH user name cannot be used in a sudoers rule');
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
if ! id "$U" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/sh "$U" 2>/dev/null || adduser -D -s /bin/sh "$U"
  # No usable password, but not "locked": sshd refuses key logins for locked accounts when PAM is off.
  usermod -p '*' "$U" 2>/dev/null || sed -i "s/^$U:[^:]*:/$U:*:/" /etc/shadow
fi
${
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
}

export function remoteSetupScript(i: RemoteSetupInput): string {
  if (!/^[a-z_][a-z0-9_-]*$/.test(i.user)) throw new SufoxError('INVALID_REQUEST', 'the SSH user name cannot be used in a sudoers rule');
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
# Copy the sufox-remote binary next to this script, review, then run as root on the server. It:
#   - installs the gate at ${i.gatePath} (root-owned);
#   - trusts grants signed by this Sufox installation only (key ${i.signingKey.keyId});
#   - creates the account "${i.user}" whose key can start the gate and nothing else;
#   - lets that account run the gate as root. The gate runs a command only for a valid, unexpired,
#     unused grant addressed to this server that also passes /etc/sufox-remote/config.json.
# To undo: rm -r /etc/sufox-remote /var/lib/sufox-remote ${i.gatePath} /etc/sudoers.d/sufox-remote; userdel -r ${i.user}
set -eu
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
[ -f ./sufox-remote ] || { echo "sufox-remote not found next to this script" >&2; exit 1; }
U=${shq(i.user)}
install -m 755 -o root -g root ./sufox-remote ${shq(i.gatePath)}
install -d -m 755 -o root -g root /etc/sufox-remote
install -d -m 700 -o root -g root /var/lib/sufox-remote
if [ ! -f /etc/sufox-remote/config.json ]; then
  cat > /etc/sufox-remote/config.json <<'SUFOX_CONFIG'
${config}
SUFOX_CONFIG
  chmod 644 /etc/sufox-remote/config.json
else
  echo "keeping existing /etc/sufox-remote/config.json; add this key to trustedKeys if it is missing:" >&2
  echo '  "${i.signingKey.keyId}": "${i.signingKey.publicKey}"' >&2
fi
if ! id "$U" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/sh "$U" 2>/dev/null || adduser -D -s /bin/sh "$U"
  # No usable password, but not "locked": sshd refuses key logins for locked accounts when PAM is off.
  usermod -p '*' "$U" 2>/dev/null || sed -i "s/^$U:[^:]*:/$U:*:/" /etc/shadow
fi
${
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
