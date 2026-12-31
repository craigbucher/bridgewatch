# Changelog

## 0.1.6 - 2026-12-31

- Add `restarted` alert: one notification when the Pi reboots (`server rebooted`) or Tor restarts (`service restarted`).
- `status` shows per-country client counts (`Countries (24 h)`) from Tor's `status/clients-seen` summary, with a note that Tor rounds each count up to a multiple of 8.

## 0.1.5 - 2026-12-27

- Add `alert` command: checks stored history and sends ntfy notifications when a condition starts, persists, or clears.
- Add the `no_data` alert condition for missing recent checks.
- Add the `[alert]` config section for the ntfy URL, topic, and optional token.
- Add hourly alert systemd service and timer.
- Track fish helper scripts and make `bw-publish` check `CHANGELOG.md`.

## 0.1.4 - 2026-12-27

- Fix: the 0.1.3 changelog entry was missing from the 0.1.3 release.

## 0.1.3 - 2026-12-27

- Add a `pi` backend that reports Raspberry Pi under-voltage, throttling, and temperature flags.
- `status` now checks all applicable backends by default (`--backend all|tor|pi`).
- `history` shows `-` for backends without byte counters.
- `record` stores the snapshots it collected even if one backend fails.
- License under GPL-3.0-or-later.

## 0.1.2 - 2026-12-23

- Add README.
- Split the release-check skill into release-check and release-prep skills.
- Add the changelog-writer agent.

## 0.1.1 - 2026-12-22

- Add CLI scaffold, `status` and `detect` commands, and the Tor backend.
- Add SQLite storage for recorded snapshots.
- Add Rich table and JSON output with exit codes.
- Add config validation, redacting filter, and test suite with fakes.
- Add `--debug` option.
- Add release-check skill and deploy unit/timer files.
