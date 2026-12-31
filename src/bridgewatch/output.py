"""Format snapshots for CLI output."""

import json
from collections.abc import Sequence
from datetime import UTC, datetime

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from bridgewatch.backends.base import Snapshot
from bridgewatch.store import DayStats

_BYTE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")

_DETAIL_LABELS = {
    "version": "Tor version",
    "fingerprint_sha1": "Fingerprint hash",
    "bootstrap_phase": "Bootstrap",
    "note": "Note",
    "reachability": "Reachability",
    "throttled": "Throttled (raw)",
    "countries": "Countries (24 h)",
}

_COUNTRIES_NOTE = "Tor rounds each country count up to a multiple of 8."


def format_uptime(seconds: int | None) -> str:
    """Return a short human-readable uptime such as ``3d 4h``."""
    if seconds is None or seconds < 0:
        return "n/a"
    if seconds < 60:
        return f"{seconds}s"
    minutes, remainder = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {remainder}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h"


def format_bytes(count: int | None) -> str:
    """Return a human-readable byte count such as ``1.2 GiB``."""
    if count is None or count < 0:
        return "n/a"
    value = float(count)
    unit = _BYTE_UNITS[0]
    for next_unit in _BYTE_UNITS[1:]:
        if value < 1024:
            break
        value /= 1024
        unit = next_unit
    if unit == _BYTE_UNITS[0]:
        return f"{int(value)} {unit}"
    return f"{value:.1f} {unit}"


def _iso_utc(timestamp: datetime) -> str:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC).isoformat().replace("+00:00", "Z")


def snapshot_to_dict(snapshot: Snapshot) -> dict[str, object]:
    """Return the JSON-serialisable form of one snapshot."""
    return {
        "timestamp": _iso_utc(snapshot.timestamp),
        "backend": snapshot.backend,
        "healthy": snapshot.healthy,
        "uptime_s": snapshot.uptime_s,
        "bytes_read": snapshot.bytes_read,
        "bytes_written": snapshot.bytes_written,
        "clients_24h": snapshot.clients_24h,
        "details": dict(snapshot.details),
        "problems": list(snapshot.problems),
    }


def format_json(snapshots: Sequence[Snapshot]) -> str:
    """Return one JSON object that contains the snapshot list."""
    return json.dumps(
        {"snapshots": [snapshot_to_dict(snapshot) for snapshot in snapshots]},
        indent=2,
    )


def _optional_int(value: int | None) -> str:
    return "n/a" if value is None else str(value)


def _snapshot_table(snapshot: Snapshot) -> Table:
    if snapshot.healthy:
        title = Text(f"{snapshot.backend}  ✔ healthy", style="green")
    else:
        title = Text(f"{snapshot.backend}  ✘ unhealthy", style="red")
    table = Table(title=title, caption=_iso_utc(snapshot.timestamp))
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Uptime", format_uptime(snapshot.uptime_s))
    if snapshot.bytes_read is not None or snapshot.bytes_written is not None:
        table.add_row(
            "Read / written",
            f"{format_bytes(snapshot.bytes_read)} / {format_bytes(snapshot.bytes_written)}",
        )
    if snapshot.clients_24h is not None:
        table.add_row("Clients (24 h)", _optional_int(snapshot.clients_24h))
    for key, value in snapshot.details.items():
        table.add_row(_DETAIL_LABELS.get(key, key), value)
    return table


def format_table(snapshots: Sequence[Snapshot]) -> Group:
    """Build one vertical table per snapshot, with its problems below."""
    renderables: list[RenderableType] = []
    for snapshot in snapshots:
        renderables.append(_snapshot_table(snapshot))
        if "countries" in snapshot.details:
            renderables.append(Text(_COUNTRIES_NOTE, style="dim"))
        if snapshot.problems:
            lines = "\n".join(f"✘ {problem}" for problem in snapshot.problems)
            renderables.append(Text(lines, style="red"))
    return Group(*renderables)


def exit_code_for(snapshots: Sequence[Snapshot]) -> int:
    """Return 0 if all snapshots are healthy, else 1."""
    return 0 if all(snapshot.healthy for snapshot in snapshots) else 1


def _healthy_pct(stats: DayStats) -> float:
    if stats.checks == 0:
        return 0.0
    return stats.healthy_checks / stats.checks * 100


def format_history_table(days: Sequence[DayStats], warnings: Sequence[str]) -> Group:
    """Build the Rich history table with warnings below it."""
    table = Table(title="History")
    table.add_column("Backend")
    table.add_column("Day")
    table.add_column("Read")
    table.add_column("Written")
    table.add_column("Peak clients")
    table.add_column("Healthy %")
    table.add_column("Checks")
    for stats in days:
        table.add_row(
            stats.backend,
            stats.day.isoformat(),
            "-" if stats.bytes_read is None else format_bytes(stats.bytes_read),
            "-" if stats.bytes_written is None else format_bytes(stats.bytes_written),
            _optional_int(stats.peak_clients_24h),
            f"{_healthy_pct(stats):.1f}%",
            str(stats.checks),
        )
    renderables: list[RenderableType] = [table]
    for warning in warnings:
        renderables.append(Text(f"⚠ {warning}", style="yellow"))
    return Group(*renderables)


def format_history_json(days: Sequence[DayStats], warnings: Sequence[str]) -> str:
    """Return history as one JSON object with days and warnings."""
    payload = {
        "days": [
            {
                "backend": stats.backend,
                "date": stats.day.isoformat(),
                "bytes_read": stats.bytes_read,
                "bytes_written": stats.bytes_written,
                "peak_clients_24h": stats.peak_clients_24h,
                "healthy_checks": stats.healthy_checks,
                "checks": stats.checks,
                "healthy_pct": round(_healthy_pct(stats), 1),
            }
            for stats in days
        ],
        "warnings": list(warnings),
    }
    return json.dumps(payload, indent=2)
