#!/bin/sh
# Entry point of the UI test container: a session bus, an unlocked keyring and a virtual display.
set -eu
export HOME=/work/uhome XDG_RUNTIME_DIR=/work/run
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" /work/shots
chmod 700 "$XDG_RUNTIME_DIR"
DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address)
export DBUS_SESSION_BUS_ADDRESS
printf 'uitest-keyring\n' | gnome-keyring-daemon --unlock --components=secrets >/dev/null
Xvfb :99 -screen 0 1280x860x24 -nolisten tcp >/work/xvfb.log 2>&1 &
cat > /work/session.env <<ENV
export HOME=$HOME
export XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR
export DBUS_SESSION_BUS_ADDRESS='$DBUS_SESSION_BUS_ADDRESS'
export DISPLAY=:99
export SUFOX_HOME=/work/sufox
export LANG=C.UTF-8
ENV
echo ready
exec sleep infinity
