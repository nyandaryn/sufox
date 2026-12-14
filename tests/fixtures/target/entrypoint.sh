#!/bin/sh
# Test target: sshd + sudo with one unprivileged user. Never use real credentials here.
set -eu
: "${TARGET_USER:=deploy}"
: "${TARGET_SHELL:=/bin/sh}"
if ! id "$TARGET_USER" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd -m -s "$TARGET_SHELL" "$TARGET_USER"
  else
    adduser -D -s "$TARGET_SHELL" "$TARGET_USER"
  fi
fi
printf '%s:%s\n' "$TARGET_USER" "$TARGET_PASSWORD" | chpasswd
home=$(getent passwd "$TARGET_USER" | cut -d: -f6)
mkdir -p "$home/.ssh"
printf '%s\n' "$TARGET_AUTHKEY" > "$home/.ssh/authorized_keys"
chown -R "$TARGET_USER" "$home/.ssh"
chmod 700 "$home/.ssh"
chmod 600 "$home/.ssh/authorized_keys"
ssh-keygen -A >/dev/null
mkdir -p /run/sshd /etc/sudoers.d
printf '%s ALL=(ALL:ALL) ALL\n' "$TARGET_USER" > /etc/sudoers.d/sufox-test
chmod 440 /etc/sudoers.d/sufox-test
exec "$(command -v sshd)" -D -e -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
