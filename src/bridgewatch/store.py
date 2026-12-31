"""SQLite history store for snapshots."""

import json
import os
import sqlite3
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from bridgewatch.backends.base import Snapshot

SCHEMA_VERSION = 2
SQLITE_TIMEOUT_S = 10
_COLUMNS = (
    "id, timestamp, backend, healthy, uptime_s, bytes_read, bytes_written, "
    "clients_24h, details, problems"
)
_SNAPSHOTS_TABLE_SQL = (
    "CREATE TABLE IF NOT EXISTS snapshots ("
    "id INTEGER PRIMARY KEY, "
    "timestamp INTEGER NOT NULL, "
    "backend TEXT NOT NULL, "
    "healthy INTEGER NOT NULL, "
    "uptime_s INTEGER, "
    "bytes_read INTEGER, "
    "bytes_written INTEGER, "
    "clients_24h INTEGER, "
    "details TEXT NOT NULL, "
    "problems TEXT NOT NULL)"
)
_SNAPSHOTS_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_snapshots_backend_timestamp "
    "ON snapshots (backend, timestamp)"
)
_ALERTS_TABLE_SQL = (
    "CREATE TABLE IF NOT EXISTS alerts ("
    "backend TEXT NOT NULL, "
    "condition TEXT NOT NULL, "
    "first_seen INTEGER NOT NULL, "
    "last_sent INTEGER NOT NULL, "
    "PRIMARY KEY (backend, condition))"
)


def default_db_path() -> Path:
    """Return the default history database path.

    Use $XDG_DATA_HOME when set, else ~/.local/share.
    """
    xdg_data_home = os.environ.get("XDG_DATA_HOME")
    if xdg_data_home:
        base = Path(xdg_data_home)
    else:
        base = Path.home() / ".local" / "share"
    return base / "bridgewatch" / "history.db"


def _to_epoch(timestamp: datetime) -> int:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return int(timestamp.timestamp())


def _from_epoch(epoch: int) -> datetime:
    return datetime.fromtimestamp(epoch, UTC)


def _row_to_snapshot(row: tuple[Any, ...]) -> Snapshot:
    return Snapshot(
        timestamp=_from_epoch(row[1]),
        backend=row[2],
        healthy=bool(row[3]),
        uptime_s=row[4],
        bytes_read=row[5],
        bytes_written=row[6],
        clients_24h=row[7],
        details=json.loads(row[8]),
        problems=tuple(json.loads(row[9])),
        row_id=row[0],
    )


class ConditionState(StrEnum):
    """State of an alert condition for one backend."""

    ACTIVE = "active"
    CLEAR = "clear"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class AlertRow:
    """Stored alert state for one condition on one backend."""

    backend: str
    condition: str
    first_seen: int
    last_sent: int


class Store:
    """Read and write snapshots in a SQLite database."""

    def __init__(self, path: Path) -> None:
        """Open the database and create the schema if needed."""
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, timeout=SQLITE_TIMEOUT_S)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
            )
            row = self._conn.execute(
                "SELECT version FROM schema_version LIMIT 1"
            ).fetchone()
            if row is None:
                self._conn.execute(_SNAPSHOTS_TABLE_SQL)
                self._conn.execute(_SNAPSHOTS_INDEX_SQL)
                self._conn.execute(_ALERTS_TABLE_SQL)
                self._conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?)",
                    (SCHEMA_VERSION,),
                )
            elif row[0] == 1:
                self._conn.execute(_ALERTS_TABLE_SQL)
                self._conn.execute("UPDATE schema_version SET version = 2")
            elif row[0] != SCHEMA_VERSION:
                raise sqlite3.DatabaseError(f"unsupported schema version: {row[0]}")

    def insert(self, snapshot: Snapshot) -> None:
        """Insert one snapshot."""
        with self._conn:
            self._conn.execute(
                "INSERT INTO snapshots (timestamp, backend, healthy, uptime_s, "
                "bytes_read, bytes_written, clients_24h, details, problems) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _to_epoch(snapshot.timestamp),
                    snapshot.backend,
                    int(snapshot.healthy),
                    snapshot.uptime_s,
                    snapshot.bytes_read,
                    snapshot.bytes_written,
                    snapshot.clients_24h,
                    json.dumps(dict(snapshot.details)),
                    json.dumps(list(snapshot.problems)),
                ),
            )

    def snapshots_since(self, since: datetime) -> list[Snapshot]:
        """Return snapshots at or after ``since`` plus the last earlier one per backend."""
        start = _to_epoch(since)
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM snapshots WHERE timestamp >= ? "
            "ORDER BY timestamp, id",
            (start,),
        ).fetchall()
        baselines = self._conn.execute(
            f"SELECT {_COLUMNS} FROM snapshots WHERE timestamp < ? AND timestamp = "
            "(SELECT MAX(timestamp) FROM snapshots AS earlier "
            "WHERE earlier.backend = snapshots.backend AND earlier.timestamp < ?) "
            "ORDER BY timestamp, id",
            (start, start),
        ).fetchall()
        return [_row_to_snapshot(row) for row in baselines + rows]

    def prune_before(self, cutoff: datetime) -> int:
        """Delete snapshots before ``cutoff`` and return the number deleted."""
        with self._conn:
            cursor = self._conn.execute(
                "DELETE FROM snapshots WHERE timestamp < ?",
                (_to_epoch(cutoff),),
            )
        return int(cursor.rowcount)

    def list_alerts(self) -> list[AlertRow]:
        """Return all alert rows ordered by condition and backend."""
        rows = self._conn.execute(
            "SELECT backend, condition, first_seen, last_sent "
            "FROM alerts ORDER BY condition, backend"
        ).fetchall()
        return [AlertRow(*row) for row in rows]

    def upsert_alert(self, alert: AlertRow) -> None:
        """Insert or update one alert row."""
        with self._conn:
            self._conn.execute(
                "INSERT INTO alerts (backend, condition, first_seen, last_sent) "
                "VALUES (?, ?, ?, ?) "
                "ON CONFLICT (backend, condition) DO UPDATE SET "
                "first_seen = excluded.first_seen, "
                "last_sent = excluded.last_sent",
                (
                    alert.backend,
                    alert.condition,
                    alert.first_seen,
                    alert.last_sent,
                ),
            )

    def delete_alert(self, backend: str, condition: str) -> None:
        """Delete one alert row."""
        with self._conn:
            self._conn.execute(
                "DELETE FROM alerts WHERE backend = ? AND condition = ?",
                (backend, condition),
            )

    def close(self) -> None:
        """Close the database connection."""
        self._conn.close()


@dataclass(frozen=True)
class DayStats:
    """Aggregated history for one backend and one local calendar day."""

    backend: str
    day: date
    bytes_read: int | None
    bytes_written: int | None
    peak_clients_24h: int | None
    healthy_checks: int
    checks: int


@dataclass
class _DayAccumulator:
    bytes_read: int = 0
    bytes_written: int = 0
    seen_read: bool = False
    seen_written: bool = False
    peak_clients_24h: int | None = None
    healthy_checks: int = 0
    checks: int = 0


def _delta(current: int, previous: int | None, *, restarted: bool = False) -> int:
    if previous is None:
        return 0
    if restarted or current < previous:
        return current
    return current - previous


def uptime_restarted(current: int | None, previous: int | None) -> bool:
    """Return True when an uptime is lower than the previous uptime."""
    return current is not None and previous is not None and current < previous


def aggregate_days(
    snapshots: Sequence[Snapshot],
    *,
    window_start: datetime,
    now: datetime,
) -> list[DayStats]:
    """Group snapshots by backend and local day over the selected window.

    Counter resets count the new value as the increase. Snapshots with a
    ``None`` counter do not change the previous reading.
    """
    start_day = window_start.astimezone().date()
    end_day = now.astimezone().date()

    grouped: dict[str, list[Snapshot]] = defaultdict(list)
    for snapshot in snapshots:
        grouped[snapshot.backend].append(snapshot)

    result: list[DayStats] = []
    for backend in sorted(grouped):
        ordered = sorted(grouped[backend], key=lambda item: item.timestamp)
        days: dict[date, _DayAccumulator] = {}
        prev_read: int | None = None
        prev_written: int | None = None
        prev_uptime: int | None = None
        for snapshot in ordered:
            local_day = snapshot.timestamp.astimezone().date()
            in_window = start_day <= local_day <= end_day
            acc = days.setdefault(local_day, _DayAccumulator()) if in_window else None
            restarted = uptime_restarted(snapshot.uptime_s, prev_uptime)
            if snapshot.uptime_s is not None:
                prev_uptime = snapshot.uptime_s

            if snapshot.bytes_read is not None:
                delta_read = _delta(snapshot.bytes_read, prev_read, restarted=restarted)
                if acc is not None:
                    acc.bytes_read += delta_read
                    acc.seen_read = True
                prev_read = snapshot.bytes_read
            if snapshot.bytes_written is not None:
                delta_written = _delta(
                    snapshot.bytes_written, prev_written, restarted=restarted
                )
                if acc is not None:
                    acc.bytes_written += delta_written
                    acc.seen_written = True
                prev_written = snapshot.bytes_written

            if acc is not None:
                clients = snapshot.clients_24h
                if clients is not None and (
                    acc.peak_clients_24h is None or clients > acc.peak_clients_24h
                ):
                    acc.peak_clients_24h = clients
                acc.healthy_checks += int(snapshot.healthy)
                acc.checks += 1

        for local_day in sorted(days):
            acc = days[local_day]
            result.append(
                DayStats(
                    backend=backend,
                    day=local_day,
                    bytes_read=acc.bytes_read if acc.seen_read else None,
                    bytes_written=acc.bytes_written if acc.seen_written else None,
                    peak_clients_24h=acc.peak_clients_24h,
                    healthy_checks=acc.healthy_checks,
                    checks=acc.checks,
                )
            )
    return result


@dataclass(frozen=True)
class NoTrafficResult:
    """No-traffic check result for one backend."""

    backend: str
    state: ConditionState


def no_traffic_warnings(
    snapshots: Sequence[Snapshot], *, now: datetime
) -> list[NoTrafficResult]:
    """Return the no-traffic state for each backend in the snapshots."""
    cutoff = now - timedelta(hours=24)
    grouped: dict[str, list[Snapshot]] = defaultdict(list)
    for snapshot in snapshots:
        grouped[snapshot.backend].append(snapshot)

    results: list[NoTrafficResult] = []
    for backend in sorted(grouped):
        ordered = sorted(grouped[backend], key=lambda item: item.timestamp)
        older = [item for item in ordered if item.timestamp <= cutoff]
        recent = [item for item in ordered if item.timestamp > cutoff]
        if not older or not recent:
            results.append(NoTrafficResult(backend, ConditionState.UNKNOWN))
            continue
        if not all(item.healthy for item in recent):
            results.append(NoTrafficResult(backend, ConditionState.CLEAR))
            continue
        prev_read = next(
            (
                item.bytes_read
                for item in reversed(older)
                if item.bytes_read is not None
            ),
            None,
        )
        prev_written = next(
            (
                item.bytes_written
                for item in reversed(older)
                if item.bytes_written is not None
            ),
            None,
        )
        if prev_read is None and prev_written is None:
            results.append(NoTrafficResult(backend, ConditionState.UNKNOWN))
            continue
        prev_uptime = next(
            (item.uptime_s for item in reversed(older) if item.uptime_s is not None),
            None,
        )
        total = 0
        saw_reading = False
        for item in recent:
            restarted = uptime_restarted(item.uptime_s, prev_uptime)
            if item.uptime_s is not None:
                prev_uptime = item.uptime_s
            if item.bytes_read is not None:
                saw_reading = True
                if prev_read is not None:
                    total += _delta(item.bytes_read, prev_read, restarted=restarted)
                prev_read = item.bytes_read
            if item.bytes_written is not None:
                saw_reading = True
                if prev_written is not None:
                    total += _delta(
                        item.bytes_written, prev_written, restarted=restarted
                    )
                prev_written = item.bytes_written
        if not saw_reading:
            state = ConditionState.UNKNOWN
        elif total == 0:
            state = ConditionState.ACTIVE
        else:
            state = ConditionState.CLEAR
        results.append(NoTrafficResult(backend, state))
    return results


def format_no_traffic_warning(backend: str) -> str:
    """Return the history warning text for one backend."""
    return f"{backend}: healthy for the last 24 hours, but bytes did not increase"


def format_no_traffic_warnings(results: Sequence[NoTrafficResult]) -> list[str]:
    """Return the history warning lines for active no-traffic results."""
    return [
        format_no_traffic_warning(result.backend)
        for result in results
        if result.state is ConditionState.ACTIVE
    ]
