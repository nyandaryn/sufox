#!/bin/sh
# Installs Sufox for the current user, or system-wide when run as root.
#
#   packaging/linux/install.sh            ~/.local/bin, ~/.local/share/applications
#   sudo packaging/linux/install.sh       /usr/local/bin, polkit policy, desktop entry for everyone
#
# A system-wide install is the stronger one: programs running as you cannot replace root-owned binaries,
# and the polkit policy (needed for "confirm with the system") can only be installed by root.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dist=${SUFOX_DIST:-$here/../../dist}
for f in sufox sufox-desktop; do
  [ -x "$dist/$f" ] || { echo "missing $dist/$f: build it first (bun tools/build.ts, tools/build-desktop.sh)" >&2; exit 1; }
done

# The Sufox Remote gate programs, one per server platform: "Set up the server" copies the right one.
gates() {
  found=0
  for g in "$dist"/sufox-remote-linux-*; do
    [ -f "$g" ] || continue
    install -d "$1"
    install -m 0755 "$g" "$1/"
    found=1
  done
  [ "$found" = 1 ] || echo "Not installed: sufox-remote (build it with: bun tools/build.ts remote). Sufox Remote servers then need the script run by hand."
}

if [ "$(id -u)" -eq 0 ]; then
  bin=/usr/local/bin apps=/usr/share/applications icons=/usr/share/icons/hicolor/512x512/apps
  install -d "$bin" "$apps" "$icons" /usr/share/polkit-1/actions
  install -m 0755 "$dist/sufox" "$dist/sufox-desktop" "$bin/"
  gates /usr/local/lib/sufox
  install -m 0644 "$here/science.sufox.policy" /usr/share/polkit-1/actions/
  install -m 0644 "$here/sufox.desktop" "$apps/"
  install -m 0644 "$here/sufox.png" "$icons/sufox.png"
  echo "Installed to $bin with the polkit policy. Each user then runs: sufox init"
else
  bin=$HOME/.local/bin apps=${XDG_DATA_HOME:-$HOME/.local/share}/applications icons=${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/512x512/apps
  install -d "$bin" "$apps" "$icons"
  install -m 0755 "$dist/sufox" "$dist/sufox-desktop" "$bin/"
  gates "$HOME/.local/lib/sufox"
  install -m 0644 "$here/sufox.desktop" "$apps/"
  install -m 0644 "$here/sufox.png" "$icons/sufox.png"
  echo "Installed to $bin (make sure it is on PATH). Next: sufox init"
  echo "Not installed: the polkit policy (needs root). Without it \"confirm with the system\" stays off."
fi
