# bridgewatch

bridgewatch monitors a Tor obfs4 bridge on a Raspberry Pi 4 (1 GB RAM).
It reads status from the local Tor control socket, checks the obfs4 port,
prints a snapshot, and stores snapshots in SQLite for history.

There are two backends: `tor` and `pi`.
- `tor` reads bridge state from the local Tor control socket.
- `pi` reads Raspberry Pi power and thermal state with `vcgencmd get_throttled`.
  It reports under-voltage, throttling, and soft temperature limit flags.
  It also reports the raw throttled value and uptime from `/proc/uptime`.

## Install

You need Python 3.12 or newer and uv.

From the repository root:

```fish
uv tool install .
```

This puts the `bridgewatch` command in `~/.local/bin`.
If that directory is not on your `PATH`, run `uv tool update-shell` and open a new shell.

To update after you change the code:

```fish
uv tool install --force .
```

Check the install:

```fish
bridgewatch version
```

## Configure

bridgewatch reads `~/.config/bridgewatch/config.toml`.
If the file is missing, it uses the defaults.

```toml
[tor]
control_socket = "/run/tor/control"
obfs4_port = 12345  # Replace with your bridge's obfs4 port.

[alert]
ntfy_url = "https://ntfy.sh"
topic = "replace-with-a-long-random-topic"
token = "replace-with-your-token"  # Optional.
```

- `tor.control_socket`: path to the local Tor control socket.
  The default is `/run/tor/control`.
- `tor.obfs4_port`: the obfs4 listening port, from 1 to 65535.
  Set this value. If it is not set, `status` reports a problem.
- `alert.ntfy_url`: the ntfy server URL. Use `http` or `https` with a host.
  A trailing `/` is removed.
- `alert.topic`: the ntfy topic. Use 1 to 64 letters, digits, `_`, or `-`.
  Choose a long random string and keep it private.
- `alert.token`: optional ntfy access token.

If the `[alert]` section is missing or empty, alerts are disabled.

Secrets and machine-specific settings live in this file, never in the repo.

## Raspberry Pi setup

These steps are for Raspberry Pi OS on a Pi 4.
Run them on the Pi over SSH.

### 1. Prerequisites

You need a working Tor obfs4 bridge.
Follow the Tor Project guide: https://community.torproject.org/relay/setup/bridge/

Forward the ORPort and the obfs4 port on your router (TCP).
If your router does not allow inbound IPv6, set this in your `torrc`:

```text
ORPort <port> IPv4Only
```

Replace `<port>` with your ORPort.
Without this line, Tor's reachability test never succeeds, and bridgewatch
reports the bridge as unhealthy.

Make sure Tor is running and exposes its control socket at `/run/tor/control`.
This is the default on Raspberry Pi OS.
If you use a different path, set `tor.control_socket` in your config.

### 2. Add your user to the `debian-tor` group

The Tor control socket is owned by the `debian-tor` group.
Add your user to that group:

```sh
sudo usermod -aG debian-tor $USER
```

Then log out and back in, or reboot, so the new group applies.
Check it with:

```sh
id
```

`debian-tor` must appear in the output.

### 3. Set the obfs4 port

Read the obfs4 port from your bridge configuration.
Set `tor.obfs4_port` in `~/.config/bridgewatch/config.toml` to that port.
Do not copy the bridge line or its cert value into the repo or config.

### 4. Add your user to the `video` group (for `pi`)

The `pi` backend runs `/usr/bin/vcgencmd get_throttled`.
On Raspberry Pi OS this command needs access to `/dev/vcio`.
If it fails with a permission error, add your user to the `video` group:

```fish
sudo usermod -aG video $USER
```

Then log out and back in, or reboot, so the new group applies.

The `pi` backend applies only when `/usr/bin/vcgencmd` exists.
Commands that use all backends skip it on other machines.

### 5. Check the setup

```sh
bridgewatch detect
```

If it prints `tor: available`, the setup is complete.

## Commands

`--debug` is a global option. Put it before the command.
It sends debug logs to stderr, and the logs are redacted.

```fish
bridgewatch --debug status
```

### `bridgewatch version`

Print the package version.

```fish
bridgewatch version
```

### `bridgewatch status`

Collect one snapshot per available backend and print one table per snapshot.
Options:

- `--backend all|tor|pi` (default `all`)
- `--format table|json` (default `table`)

```fish
bridgewatch status
bridgewatch status --backend tor --format json
bridgewatch status --backend pi
```

With `--backend all`, backends that do not apply to this machine are skipped.
An applicable backend is always collected, even when it is down.
So a missing Tor socket shows as an unhealthy `tor` snapshot.

When Tor reports `status/clients-seen`, the `tor` table shows a `Countries (24 h)` row, for example `IR 40, DE 16, US 16, CH 8, CN 8`.
Countries are sorted by count (highest first), then by code.
Unknown countries show as `??`.
Tor rounds each country count up to a multiple of 8, so the numbers are approximate.
The table prints this note below it.
JSON output includes the same string in `details.countries` (absent when the summary is missing or malformed).

Exit code 0 means all snapshots are healthy.
Exit code 1 means at least one snapshot is unhealthy, or no backend applies.

### `bridgewatch record`

Collect one snapshot from every applicable backend and store it.
Backends that do not apply to this machine are skipped.
The database is `~/.local/share/bridgewatch/history.db`.
If `XDG_DATA_HOME` is set, the path is `$XDG_DATA_HOME/bridgewatch/history.db`.

```fish
bridgewatch record
```

`record` prints nothing on success.
It also stores unhealthy snapshots and still exits 0.

### `bridgewatch alert`

Check stored history and send phone notifications through ntfy.
If the config has no `[alert]` section, it prints one line and exits 0.

```fish
bridgewatch alert
bridgewatch alert --test
```

Conditions:

- `no_traffic`: the `tor` backend was healthy for 24 hours but its byte counters did not increase.
- `no_data`: the newest stored snapshot is older than 2 hours.
- `restarted`: the `pi` uptime dropped (the Pi rebooted), or the `tor` uptime dropped (Tor restarted).
  It sends one notification per restart: `server rebooted` for `pi`, or `service restarted` for `tor`.
  It has no reminders and no resolved message.
  A Pi reboot suppresses the matching Tor restart message for the same event.

Each condition can be active, clear, or unknown (not enough data).
The command sends a notification when a condition starts, again every 24 hours while it persists, and once when it clears.
An unknown state changes nothing.
A condition that clears without enough data does not send a resolved message.
The first alert run after upgrading reports any restart from the previous 24 hours.

The notification title is `home server`.
The text is generic, such as `home server: no traffic for 24 hours` or `home server: no recent checks`.
It never includes bridge lines, fingerprints, IP addresses, ports, or backend names.
The topic and token are never printed or logged.

`--test` sends one test notification and does not read or change alert state.
It exits 2 if `[alert]` is missing or the send fails.

`alert` prints nothing on success.
It exits 2 if config, database, or sending fails, or if a condition has no label.

### `bridgewatch history`

Show per-day traffic and health from stored snapshots.
Options:

- `--days N` (default 7, must be at least 1)
- `--format table|json` (default `table`)

```fish
bridgewatch history
bridgewatch history --days 30 --format json
```

For each day, the output shows bytes read, bytes written, peak clients, healthy percentage, and the number of checks.
For a backend with no byte counters that day (for example `pi`), read and written show `-`.
JSON keeps `null` for those values.
The command warns when a backend was healthy for 24 hours but its byte counters did not increase.

### `bridgewatch prune`

Delete stored snapshots older than the keep window.
It prints the number of deleted snapshots.
Option:

- `--keep-days N` (default 90, must be at least 1)

```fish
bridgewatch prune --keep-days 90
```

### `bridgewatch detect`

Report each backend and the reason it is not available.

```fish
bridgewatch detect
```

Exit code 0 means at least one backend is available.
Exit code 1 means no backend is available.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. For `status`, all snapshots are healthy. For `detect`, at least one backend is available. `record` also exits 0 when the stored snapshot is unhealthy. `alert` exits 0 when alerts are disabled or nothing needed sending. |
| 1 | Unhealthy state. `status` found an unhealthy snapshot, including when Tor isn't running or can't be reached, or when no backend applies. `detect` found no available backend. |
| 2 | Error. This includes a bad config, an invalid option or argument, an unknown backend or format, permission denied for the Tor control socket, a storage failure, or an alert send failure. |

## Record history automatically

The `deploy/` directory has systemd user units.
They record a snapshot every 15 minutes, prune old snapshots every week, and check alerts every hour.
See `deploy/README.md` for install steps.

## Security notes

- bridgewatch never prints, logs, or stores bridge lines, full fingerprints, or client IPs.
  It stores a SHA-1 hash of the fingerprint, not the full fingerprint.
- The Tor control socket and port are local only.
  Never expose them on `0.0.0.0`.
- The obfs4 transport listens on `0.0.0.0` on purpose, because clients must reach it.
  Do not change it.
- The obfs4 port comes from config.
  It is never hardcoded in code or tests.
- Secrets and machine-specific settings live in `~/.config/bridgewatch/config.toml`, never in the repo.
- The ntfy topic and token are never printed or logged. Alert errors hide both values.
- bridgewatch does not log exceptions with tracebacks.
  The redacting filter does not cover traceback text.

## License

bridgewatch is licensed under the GNU General Public License v3.0 or later. See [LICENSE](LICENSE).