#!/bin/sh
# End-to-end smoke test of the real desktop app, in a container with a virtual display, so nothing appears
# on the developer's screen:
#   the compiled broker starts the compiled desktop app and hands it a one-time token -> the app opens the
#   admin channel -> an agent-side `sufox sudo` waits -> a click on "Approve once" in the window -> the
#   command runs as root on a throwaway SSH target with the password from the container's keyring.
# Needs: podman, dist/sufox, dist/sufox-desktop (tools/build.ts, tools/build-desktop.sh).
#   tools/uitest/smoke.sh [workdir]        screenshots are left in <workdir>/shots
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
work=${1:-$(mktemp -d "${TMPDIR:-/tmp}/sufox-uitest.XXXXXX")}
image=localhost/sufox-uitest:latest
name=sufox-uitest-$$
bun=$(command -v bun)
[ -x "$root/dist/sufox" ] && [ -x "$root/dist/sufox-desktop" ] || { echo "build dist/sufox and dist/sufox-desktop first" >&2; exit 2; }
podman image exists "$image" || podman build -q -t "$image" -f "$root/tools/uitest/Containerfile" "$root/tools/uitest" >/dev/null

mkdir -p "$work"
# State of an earlier run in the same directory would change what this run tests.
rm -rf "$work/sufox" "$work/run" "$work/uhome" "$work/shots" "$work/session.env" "$work/result.json" "$work/result.err" "$work/broker.log"
target=$(cd "$root" && bun tools/uitest/target.ts "$work" | tail -1)
cleanup() { podman rm -f "$name" "$target" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

podman run -d --name "$name" --userns=keep-id --network host --security-opt label=disable \
  -v "$work:/work" -v "$root:/repo:ro" -v "$root/dist:/opt/sufox:ro" -v "$bun:/usr/local/bin/bun:ro" \
  -v "$root/tools/uitest/session.sh:/session.sh:ro" "$image" /session.sh >/dev/null
box() { podman exec "$name" sh -c ". /work/session.env; $1"; }
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -f "$work/session.env" ] && break; sleep 0.5; done
sleep 1

fail() { echo "FAIL: $1" >&2; box 'import -display :99 -window root /work/shots/failure.png' || true; exit 1; }
step() { echo "ok  $1"; }

box 'cd /repo && bun tools/uitest/setup.ts' | grep -q 'web-1 credential ok' || fail 'the test server was not registered'
step 'server registered, sudo password stored in the keyring and accepted by the server'

podman exec -d "$name" sh -c '. /work/session.env; exec /opt/sufox/sufox daemon run >/work/broker.log 2>&1'
sleep 2
# Started by hand the app has no token: it only asks the broker to open the real instance and exits.
box '/opt/sufox/sufox-desktop </dev/null >/dev/null 2>&1' || true
box '/opt/sufox/sufox ui >/dev/null'
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  box '/opt/sufox/sufox daemon status' | grep -q 'desktop app connected' && break
  sleep 0.5
done
box '/opt/sufox/sufox daemon status' | grep -q 'desktop app connected' || fail 'the desktop app did not open the admin channel'
step 'the broker started the desktop app; token handshake accepted'
box 'import -display :99 -window root /work/shots/1-idle.png'

podman exec -d "$name" sh -c '. /work/session.env; /opt/sufox/sufox sudo web-1 --json --reason "smoke test" -- id -u >/work/result.json 2>/work/result.err'
sleep 3
box 'import -display :99 -window root /work/shots/2-request.png'
[ -s "$work/result.json" ] && fail 'the command finished before anyone approved it'
step 'the request waits for a decision'

# "Approve once" is the only accent-coloured area in the right part of the window: find its centre in the
# screenshot instead of trusting fixed coordinates.
at=$(box 'magick /work/shots/2-request.png -crop 280x720+900+100 +repage -fuzz 6% -fill magenta -opaque "#e8590c" -fuzz 0 -fill black +opaque magenta -trim -format "%[fx:page.x+w/2+900] %[fx:page.y+h/2+100]" info:')
case $at in *[!0-9.\ ]*|'') fail "the Approve button was not found on screen ($at)" ;; esac
box "xdotool mousemove ${at%%.*} $(echo "${at#* }" | cut -d. -f1) click 1"
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do [ -s "$work/result.json" ] && break; sleep 0.5; done
box 'import -display :99 -window root /work/shots/3-done.png'
grep -q '"status": "succeeded"' "$work/result.json" || fail "not approved by the click: $(cat "$work/result.json" "$work/result.err" 2>/dev/null | head -5)"
grep -q '"stdout": "0\\n"' "$work/result.json" || fail 'the command did not run as root'
step 'clicking "Approve once" ran the command as root'

pw=$(sed -n 's/.*"password": "\(.*\)",/\1/p' "$work/target.json")
if grep -rqF -- "$pw" "$work/result.json" "$work/broker.log" "$work/sufox" 2>/dev/null; then fail 'the password appears in output, logs or the state directory'; fi
step 'the password is not in the output, the broker log or the state directory'
echo "PASS (screenshots: $work/shots)"
