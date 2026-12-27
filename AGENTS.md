# bridgewatch

Python CLI that monitors a Tor obfs4 bridge running on a
Raspberry Pi 4 (1 GB RAM).

## Stack
- Python 3.12, uv, src/ layout, Typer for the CLI, Rich for output.
- Tests: pytest. Lint and format: ruff.
- Keep runtime dependencies minimal; the target is a 1 GB Pi.

## Commands
Run after every change:
- uv run pytest
- uv run ruff check . && uv run ruff format --check .

Other:
- Sync environment: uv sync
- Auto-format: uv run ruff format .
- Use `uv run ...` for everything; never call .venv/bin/... directly.

## Architecture
- Each data source is a backend class in src/bridgewatch/backends/,
  implementing the Backend protocol in backends/base.py.
- Backends return a Snapshot dataclass; output code never talks to Tor.

## Conventions and gotchas
- Type hints on all functions; docstrings on public functions.
- No network or Tor calls in tests; use fakes and fixture files.
- Keep scope minimal; don't add features that weren't asked for.
- cli.py's `main` callback holds global options (--debug) and keeps
  commands as subcommands (Typer would otherwise treat a single-command
  app as the root command). Do not remove it.
- `__version__` comes from installed package metadata, so the package
  must be installed (uv sync) or the import fails.
- Version changes go in pyproject.toml only.

## Security rules
- Never print, log, or store bridge lines, full fingerprints, or client IPs.
- The Tor control socket/port is local only; never expose it on 0.0.0.0.
  The obfs4 transport listens on 0.0.0.0 on purpose (clients must reach
  it); that is correct, don't flag or change it.
- The obfs4 port comes from config; never hardcode it in code or tests.
- Secrets and machine-specific settings live in
  ~/.config/bridgewatch/config.toml, never in the repo.
- Do not run sudo or systemctl; write the command and I will run it.
- Never log exceptions with tracebacks (logger.exception or exc_info=True);
  the redacting filter does not cover traceback text.

## Environment
- Dev machine: Pop!_OS 24.04, fish shell, VS Code.
- When showing me shell commands, use fish syntax.
- Target: Raspberry Pi OS on a Pi 4, reached over SSH.