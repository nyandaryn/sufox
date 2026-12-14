/**
 * The fixed POSIX sh programs Sufox runs on a target. They are constants: a request never changes their
 * text. Everything request-specific (nonce, user, the approved argv) arrives as positional parameters,
 * each one single-quoted by `shQuote`, so no request data is ever spliced into code.
 *
 * Status is reported on stderr as `SUFOX:<nonce>:<MARKER>` lines. The nonce is random per run.
 *
 * Password transport (see docs/adr/0004-password-transport.md):
 *   1. `sudo -n -v` decides whether a password is needed at all. If not, none is requested (`NOAUTH`).
 *   2. Only then `READY` asks the broker for the password. It is read by the shell builtin `read`, given
 *      to `sudo -S -v` as one line followed by end of input, and the variable is cleared.
 *      `-v` authenticates without running anything, so there is no command that could read the password.
 *   3. The approved command runs in a separate `sudo -n` call whose stdin is `/dev/null`.
 * The original stdin is kept on descriptor 3 as a control channel (cancel token) and is closed for the
 * command.
 */

/** Exit status the wrappers use for "did not run"; the marker says why. */
export const WRAPPER_FAIL_STATUS = 97;

/**
 * Privileged run. Parameters: nonce, sudo path, run-as user, auth (`pw`|`none`), operation
 * (`cmd`|`file`|`test`), then the argv to run.
 */
export const SUDO_WRAPPER = `n=$1; s=$2; u=$3; a=$4; o=$5; shift 5
m() { printf '\\nSUFOX:%s:%s\\n' "$n" "$1" >&2; }
[ "$(command -v printf)" = printf ] || { echo; echo "SUFOX:$n:NOPRINTF"; exit 97; } >&2
[ -x "$s" ] || { m NOSUDO; exit 97; }
g=
if [ "$a" = pw ]; then
  e=$(LC_ALL=C "$s" -n -v 2>&1 </dev/null)
  if [ $? -eq 0 ]; then m NOAUTH; else
    case $e in
      *"password is required"*|*"authentication is required"*)
        m READY
        IFS= read -r p || { m NOINPUT; exit 97; }
        printf '%s\\n' "$p" | "$s" -S -v -p '' >/dev/null 2>&1
        r=$?; p=
        [ "$r" -eq 0 ] || { m AUTHFAIL; exit 97; }
        "$s" -n -v >/dev/null 2>&1 || { m NOCACHE; exit 97; }
        g=1 ;;
      *) m PRECHECK; printf '%s\\n' "$e" >&2; exit 97 ;;
    esac
  fi
fi
if [ "$o" = test ]; then
  if [ -n "$g" ] && /bin/sh -c '"$1" -n -v >/dev/null 2>&1; exit $?' sufox "$s"; then m TSGLOBAL; fi
  "$s" -k 2>/dev/null
  m TESTOK
  exit 0
fi
"$s" -n -l -u "$u" -- "$@" >/dev/null 2>&1 || { "$s" -k 2>/dev/null; m NOTALLOWED; exit 97; }
if [ "$o" = file ]; then
  m START
  "$s" -n -u "$u" -- "$@"
  r=$?
  "$s" -k 2>/dev/null
  m "DONE:$r"
  exit "$r"
fi
exec 3<&0 </dev/null
k=
trap 'k=1; kill -TERM "$c" 2>/dev/null || "$s" -n kill -TERM "$c" 2>/dev/null' USR1
m START
"$s" -n -u "$u" -- "$@" 3<&- &
c=$!
( IFS= read -r x <&3 && [ "$x" = "K$n" ] && kill -USR1 $$ ) >/dev/null 2>&1 &
w=$!
wait "$c"; r=$?
if [ -n "$k" ] && [ "$r" -gt 128 ]; then wait "$c"; r=$?; fi
kill "$w" 2>/dev/null
"$s" -k 2>/dev/null
if [ -n "$k" ]; then m "KILLED:$r"; else m "DONE:$r"; fi
exit "$r"`;

/** Unprivileged run as the SSH user. Parameters: nonce, then the argv. Never calls sudo. */
export const EXEC_WRAPPER = `n=$1; shift
m() { printf '\\nSUFOX:%s:%s\\n' "$n" "$1" >&2; }
exec 3<&0 </dev/null
k=
trap 'k=1; kill -TERM "$c" 2>/dev/null' USR1
m START
"$@" 3<&- &
c=$!
( IFS= read -r x <&3 && [ "$x" = "K$n" ] && kill -USR1 $$ ) >/dev/null 2>&1 &
w=$!
wait "$c"; r=$?
if [ -n "$k" ] && [ "$r" -gt 128 ]; then wait "$c"; r=$?; fi
kill "$w" 2>/dev/null
if [ -n "$k" ]; then m "KILLED:$r"; else m "DONE:$r"; fi
exit "$r"`;

/**
 * Replaces one regular file with content read from stdin. Runs as root under the sudo wrapper's `file`
 * operation. Parameters: nonce, path, sha256 of the new content, sha256 the approver saw (`-` for a file
 * that must not exist), mode for a new file, backup flag.
 *
 * Refuses symlinks, non-regular files and directories a non-root user can write to (where the path could
 * be swapped between the check and the rename). Writes a temporary file next to the target, verifies its
 * hash, then renames it over the target.
 */
export const FILE_WRITE_SCRIPT = `n=$1; f=$2; h=$3; b=$4; md=$5; bk=$6
m() { printf '\\nSUFOX:%s:%s\\n' "$n" "$1" >&2; }
fail() { m "FILE:$1"; exit 96; }
umask 077
for t in stat sha256sum mktemp dirname mv cat; do command -v "$t" >/dev/null 2>&1 || fail NOTOOLS; done
d=$(dirname -- "$f") || fail NODIR
[ -d "$d" ] && [ ! -L "$d" ] || fail NODIR
st=$(LC_ALL=C stat -c '%u %a' -- "$d") || fail NODIR
[ "\${st%% *}" = 0 ] || fail UNSAFEDIR
case "\${st##* }" in *[2367]|*[2367]?) fail UNSAFEDIR ;; esac
if [ -e "$f" ] || [ -L "$f" ]; then
  [ -f "$f" ] && [ ! -L "$f" ] || fail NOTREGULAR
  [ "$b" != - ] || fail EXISTS
  c=$(sha256sum -- "$f") || fail READFAIL
  [ "\${c%% *}" = "$b" ] || fail CHANGED
  new=
else
  [ "$b" = - ] || fail CHANGED
  new=1
fi
t=$(mktemp -- "$d/.sufox.XXXXXX") || fail TMPFAIL
trap 'rm -f -- "$t"' EXIT
cat > "$t" || fail WRITEFAIL
c=$(sha256sum -- "$t") || fail WRITEFAIL
[ "\${c%% *}" = "$h" ] || fail BADCONTENT
if [ -z "$new" ]; then
  chown "$(LC_ALL=C stat -c '%u:%g' -- "$f")" -- "$t" && chmod "$(LC_ALL=C stat -c '%a' -- "$f")" -- "$t" || fail ATTRFAIL
  if [ "$bk" = 1 ]; then
    mkdir -p /var/backups/sufox && chmod 700 /var/backups/sufox \\
      && cp -p -- "$f" "/var/backups/sufox/$(date +%Y%m%dT%H%M%S)-$(basename -- "$f")" || fail BACKUPFAIL
  fi
  c=$(sha256sum -- "$f") || fail READFAIL
  [ "\${c%% *}" = "$b" ] || fail CHANGED
else
  chown 0:0 -- "$t" && chmod "$md" -- "$t" || fail ATTRFAIL
  [ ! -e "$f" ] && [ ! -L "$f" ] || fail EXISTS
fi
mv -f -- "$t" "$f" || fail MVFAIL
trap - EXIT
if command -v restorecon >/dev/null 2>&1; then restorecon -- "$f" 2>/dev/null; fi
m FILE:OK
exit 0`;

/**
 * Unprivileged look at a host before it is trusted with anything: does quoting survive the login shell,
 * where is sudo, would it ask for a password. Sends no secret. Parameters: nonce, then the probe arguments.
 */
export const PROBE_SCRIPT = `n=$1; shift
m() { printf '\\nSUFOX:%s:%s\\n' "$n" "$1"; }
m BEGIN
for a in "$@"; do printf '%s' "$a"; m SEP; done
m ARGS
if [ "$(command -v printf)" = printf ]; then m PRINTF:builtin; else m PRINTF:external; fi
m "UID:$(id -u 2>/dev/null)"
m "USER:$(id -un 2>/dev/null)"
m "OS:$(uname -s 2>/dev/null)"
s=
for c in /usr/bin/sudo /bin/sudo /usr/local/bin/sudo /usr/sbin/sudo; do
  if [ -x "$c" ]; then s=$c; break; fi
done
if [ -n "$s" ]; then
  m "SUDO:$s"
  m "SUDOOWNER:$(LC_ALL=C stat -c '%u %a' -- "$s" 2>/dev/null)"
  m "SUDOVER:$("$s" -V 2>/dev/null | head -n 1)"
  e=$(LC_ALL=C "$s" -n -v 2>&1 </dev/null)
  if [ $? -eq 0 ]; then m SUDOAUTH:none; else
    case $e in
      *"password is required"*|*"authentication is required"*) m SUDOAUTH:password ;;
      *tty*|*terminal*) m SUDOAUTH:tty ;;
      *"not allowed"*|*"not in the sudoers"*|*"may not run sudo"*) m SUDOAUTH:denied ;;
      *) m SUDOAUTH:other ;;
    esac
  fi
else
  m SUDO:
fi
m END`;
