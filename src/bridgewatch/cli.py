import logging
import sqlite3
import sys
from datetime import UTC, datetime, timedelta

import typer
from rich.console import Console

from bridgewatch import __version__
from bridgewatch.alerts import (
    TITLE,
    AlertSendError,
    NtfySender,
    run_alerts,
    scrub,
)
from bridgewatch.backends.base import Backend
from bridgewatch.backends.pi import PiBackend
from bridgewatch.backends.tor import TorBackend
from bridgewatch.config import Config, ConfigError, load_config
from bridgewatch.output import (
    exit_code_for,
    format_history_json,
    format_history_table,
    format_json,
    format_table,
)
from bridgewatch.redact import RedactingFilter, redact
from bridgewatch.store import (
    Store,
    aggregate_days,
    default_db_path,
    format_no_traffic_warnings,
    no_traffic_warnings,
)

app = typer.Typer()


def _enable_debug_logging(ctx: typer.Context) -> None:
    """Send bridgewatch debug logs to the current stderr."""
    logger = logging.getLogger("bridgewatch")
    previous_level = logger.level
    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)

    def restore() -> None:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)

    ctx.call_on_close(restore)


@app.callback()
def main(
    ctx: typer.Context,
    debug: bool = typer.Option(
        False, "--debug", help="Log raw backend values to stderr."
    ),
) -> None:
    """Monitor a Tor bridge."""  # shown in --help
    # The callback must exist so Typer treats the app as a group of
    # subcommands instead of a single command.
    if debug:
        _enable_debug_logging(ctx)


@app.command()
def version() -> None:
    """Print the package version."""
    typer.echo(__version__)


def _load_config() -> Config:
    try:
        return load_config()
    except ConfigError as exc:
        typer.echo(f"Config error: {exc}", err=True)
        raise typer.Exit(code=2)


def _make_backend(name: str, config: Config) -> Backend:
    if name == "pi":
        return PiBackend()
    return TorBackend(
        control_socket=config.tor_control_socket,
        obfs4_port=config.obfs4_port,
    )


def _backends(config: Config) -> list[Backend]:
    return [_make_backend("tor", config), _make_backend("pi", config)]


def _open_store() -> Store:
    try:
        return Store(default_db_path())
    except (OSError, sqlite3.Error) as exc:
        logging.getLogger("bridgewatch").debug("store open failed: %s", exc)
        typer.echo(f"Error: {redact(str(exc))}", err=True)
        raise typer.Exit(code=2)


def _store_error(exc: Exception) -> None:
    logging.getLogger("bridgewatch").debug("store failed: %s", exc)
    typer.echo(f"Error: {redact(str(exc))}", err=True)
    raise typer.Exit(code=2)


@app.command()
def status(
    backend: str = typer.Option(
        "all", "--backend", help="Backend to collect from: all, tor, or pi."
    ),
    output_format: str = typer.Option(
        "table", "--format", help="Output format: table or json."
    ),
) -> None:
    """Print a snapshot from one or all backends."""
    if backend not in ("all", "tor", "pi"):
        typer.echo(f"Unknown backend: {backend}", err=True)
        raise typer.Exit(code=2)
    if output_format not in ("table", "json"):
        typer.echo(f"Unknown format: {output_format}", err=True)
        raise typer.Exit(code=2)

    config = _load_config()
    if backend == "all":
        selected = [item for item in _backends(config) if item.applicable()]
        if not selected:
            typer.echo("no applicable backends on this machine", err=True)
            raise typer.Exit(code=1)
    else:
        selected = [_make_backend(backend, config)]

    snapshots = []
    for item in selected:
        try:
            snapshots.append(item.collect())
        except PermissionError:
            typer.echo(
                "Permission denied for the Tor control socket; add your user to the debian-tor group.",
                err=True,
            )
            raise typer.Exit(code=2)
        except Exception as exc:  # noqa: BLE001 - report the failure without a traceback
            logging.getLogger("bridgewatch").debug("status failed: %s", exc)
            typer.echo(f"Error: {redact(str(exc))}", err=True)
            raise typer.Exit(code=2)

    if output_format == "json":
        typer.echo(format_json(snapshots))
    else:
        Console().print(format_table(snapshots))
    code = exit_code_for(snapshots)
    if code:
        raise typer.Exit(code=code)


@app.command()
def record() -> None:
    """Collect one snapshot from every backend and store it."""
    config = _load_config()
    store = _open_store()
    try:
        snapshots = []
        errors: list[str] = []
        for backend in _backends(config):
            if not backend.applicable():
                continue
            try:
                snapshots.append(backend.collect())
            except PermissionError:
                errors.append(
                    "Permission denied for the Tor control socket; add your user to the debian-tor group."
                )
            except Exception as exc:  # noqa: BLE001 - report without a traceback
                logging.getLogger("bridgewatch").debug("record failed: %s", exc)
                errors.append(f"Error: {redact(str(exc))}")
        try:
            for snapshot in snapshots:
                store.insert(snapshot)
        except (OSError, sqlite3.Error) as exc:
            _store_error(exc)
        for error in errors:
            typer.echo(error, err=True)
        if errors:
            raise typer.Exit(code=2)
    finally:
        store.close()


@app.command()
def history(
    days: int = typer.Option(7, "--days", help="Number of local days to show."),
    output_format: str = typer.Option(
        "table", "--format", help="Output format: table or json."
    ),
) -> None:
    """Show per-day traffic and health history."""
    if days < 1:
        typer.echo("Invalid --days: must be at least 1", err=True)
        raise typer.Exit(code=2)
    if output_format not in ("table", "json"):
        typer.echo(f"Unknown format: {output_format}", err=True)
        raise typer.Exit(code=2)

    now = datetime.now().astimezone()
    first_day = now.date() - timedelta(days=days - 1)
    window_start = datetime(
        first_day.year, first_day.month, first_day.day, tzinfo=now.tzinfo
    )
    fetch_since = min(window_start, now - timedelta(hours=24))
    store = _open_store()
    try:
        rows = store.snapshots_since(fetch_since)
    except (OSError, sqlite3.Error) as exc:
        _store_error(exc)
    finally:
        store.close()

    day_stats = aggregate_days(rows, window_start=window_start, now=now)
    warnings = format_no_traffic_warnings(no_traffic_warnings(rows, now=now))
    if output_format == "json":
        typer.echo(format_history_json(day_stats, warnings))
    else:
        Console().print(format_history_table(day_stats, warnings))


@app.command()
def prune(
    keep_days: int = typer.Option(
        90, "--keep-days", help="Number of days of history to keep."
    ),
) -> None:
    """Delete snapshots older than the keep window."""
    if keep_days < 1:
        typer.echo("Invalid --keep-days: must be at least 1", err=True)
        raise typer.Exit(code=2)
    cutoff = datetime.now(UTC) - timedelta(days=keep_days)
    store = _open_store()
    try:
        deleted = store.prune_before(cutoff)
    except (OSError, sqlite3.Error) as exc:
        _store_error(exc)
    finally:
        store.close()
    typer.echo(f"Deleted {deleted} snapshots.")


@app.command()
def detect() -> None:
    """Report which backends are available and why not."""
    config = _load_config()
    available = 0
    for backend in _backends(config):
        try:
            reason = backend.check_available()
        except Exception as exc:  # noqa: BLE001 - one backend must not stop the others
            reason = f"unexpected error: {exc}"
        if reason is None:
            typer.echo(f"{backend.name}: available")
            available += 1
        else:
            typer.echo(f"{backend.name}: not available: {reason}")
    if available == 0:
        raise typer.Exit(code=1)


@app.command()
def alert(
    test: bool = typer.Option(False, "--test", help="Send one test notification."),
) -> None:
    """Send phone alerts when stored history shows a problem."""
    config = _load_config()
    alert_config = config.alert
    if alert_config is None:
        if test:
            typer.echo(
                "Error: alerts are not configured; add an [alert] section "
                "to config.toml.",
                err=True,
            )
            raise typer.Exit(code=2)
        typer.echo("Alerts disabled: no [alert] section in config.")
        return
    secrets = tuple(
        secret
        for secret in (alert_config.topic, alert_config.token)
        if secret is not None
    )
    sender = NtfySender(alert_config)
    if test:
        body = scrub("home server: test alert", secrets)
        try:
            sender.send(TITLE, body)
        except AlertSendError as exc:
            detail = scrub(str(exc), secrets)
            logging.getLogger("bridgewatch").debug("alert test failed: %s", detail)
            typer.echo(f"Error: {detail}", err=True)
            raise typer.Exit(code=2)
        return
    store = _open_store()
    try:
        errors = run_alerts(
            store,
            alert_config,
            sender,
            datetime.now().astimezone(),
        )
    except (OSError, sqlite3.Error) as exc:
        detail = scrub(str(exc), secrets)
        logging.getLogger("bridgewatch").debug("alert store failed: %s", detail)
        typer.echo(f"Error: {detail}", err=True)
        raise typer.Exit(code=2)
    finally:
        store.close()
    for error in errors:
        typer.echo(error, err=True)
    if errors:
        raise typer.Exit(code=2)


if __name__ == "__main__":
    app()
