# bridgewatch systemd user units

These are systemd user units. Copy them into `~/.config/systemd/user/`
and enable the timers. Do not use `sudo`.

## Install and enable

### fish

```fish
mkdir -p ~/.config/systemd/user
cp deploy/bridgewatch-record.service deploy/bridgewatch-record.timer deploy/bridgewatch-prune.service deploy/bridgewatch-prune.timer deploy/bridgewatch-alert.service deploy/bridgewatch-alert.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now bridgewatch-record.timer bridgewatch-prune.timer bridgewatch-alert.timer
```

### bash

```bash
mkdir -p ~/.config/systemd/user
cp deploy/bridgewatch-record.service deploy/bridgewatch-record.timer deploy/bridgewatch-prune.service deploy/bridgewatch-prune.timer deploy/bridgewatch-alert.service deploy/bridgewatch-alert.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now bridgewatch-record.timer bridgewatch-prune.timer bridgewatch-alert.timer
```

To keep the timers running after you log out, enable lingering once:

```fish
loginctl enable-linger $USER
```

## Check

### fish

```fish
systemctl --user list-timers
journalctl --user -u bridgewatch-record
journalctl --user -u bridgewatch-record -f
journalctl --user -u bridgewatch-alert
```

### bash

```bash
systemctl --user list-timers
journalctl --user -u bridgewatch-record
journalctl --user -u bridgewatch-record -f
journalctl --user -u bridgewatch-alert
```

To run a service now without waiting for its timer:

```fish
systemctl --user start bridgewatch-record.service
systemctl --user start bridgewatch-prune.service
systemctl --user start bridgewatch-alert.service
```

## Remove

### fish

```fish
systemctl --user disable --now bridgewatch-record.timer bridgewatch-prune.timer bridgewatch-alert.timer
rm ~/.config/systemd/user/bridgewatch-record.service ~/.config/systemd/user/bridgewatch-record.timer ~/.config/systemd/user/bridgewatch-prune.service ~/.config/systemd/user/bridgewatch-prune.timer ~/.config/systemd/user/bridgewatch-alert.service ~/.config/systemd/user/bridgewatch-alert.timer
systemctl --user daemon-reload
```

### bash

```bash
systemctl --user disable --now bridgewatch-record.timer bridgewatch-prune.timer bridgewatch-alert.timer
rm ~/.config/systemd/user/bridgewatch-record.service ~/.config/systemd/user/bridgewatch-record.timer ~/.config/systemd/user/bridgewatch-prune.service ~/.config/systemd/user/bridgewatch-prune.timer ~/.config/systemd/user/bridgewatch-alert.service ~/.config/systemd/user/bridgewatch-alert.timer
systemctl --user daemon-reload
```
