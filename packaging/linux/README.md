# Linux packaging

| File                         | Purpose                                                                                                                                                                                                          |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `install.sh`                 | Copies `sufox` and `sufox-desktop` into place, and the `sufox-remote-linux-*` gate programs into `lib/sufox` (used by “Set up the server”). As root: system-wide, with the polkit policy. As a user: `~/.local`. |
| `science.sufox.policy`       | polkit action `science.sufox.approve`: lets an approval require your password or fingerprint in the system's dialog. Root-only install.                                                                          |
| `sufox.desktop`, `sufox.png` | Menu entry. It runs `sufox ui`, which asks the broker to show the app.                                                                                                                                           |

The systemd user unit is written by `sufox init` (`~/.config/systemd/user/sufox.service`), because it
carries the absolute path of the installed binary. `sufox init --no-autostart` skips it.

The desktop app must sit next to `sufox` or in `/usr/bin`, `/usr/local/bin`, `/usr/lib/sufox`, `/opt/sufox`:
the broker starts it from one of those places and nowhere else.

Runtime needs: WebKitGTK 4.1, GTK 3, `libayatana-appindicator` (tray), a Secret Service for the keychain
vault (optional), `polkit` (optional), `notify-send` (optional), OpenSSH client.

## What was verified

`install.sh` was run as a user into an empty home directory; the policy file is well-formed XML and the
desktop entry passes `desktop-file-validate`. The root path of `install.sh` and the polkit policy itself
were **not** run: the development machine's sudo needs a password that was not available
to the author. Check after a root install:

    pkaction --action-id science.sufox.approve --verbose
    sufox doctor        # "OS confirmation" should turn from info to ok

Uninstall: `sufox daemon stop`, remove the files above, `systemctl --user disable --now sufox.service`,
and delete `~/.local/share/sufox` (this deletes the encrypted vault file and the audit log).
