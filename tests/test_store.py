"""Tests for the SQLite snapshot store and history aggregation."""

import json
import os
import sqlite3
import time
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from bridgewatch.backends.base import Snapshot
from bridgewatch.store import (
    AlertRow,
    ConditionState,
    Store,
    aggregate_days,
    default_db_path,
    format_no_traffic_warnings,
    no_traffic_warnings,
)


@pytest.fixture(autouse=True)
def _utc_local_time() -> Iterator[None]:
    old_tz = os.environ.get("TZ")
    os.environ["TZ"] = "UTC"
    time.tzset()
    yield
    if old_tz is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = old_tz
    time.tzset()


def _snapshot(
    timestamp: datetime,
    *,
    backend: str = "tor",
    healthy: bool = True,
    uptime_s: int | None = 3600,
    bytes_read: int | None = 1000,
    bytes_written: int | None = 100,
    clients_24h: int | None = 3,
    details: dict[str, str] | None = None,
    problems: tuple[str, ...] = (),
) -> Snapshot:
    return Snapshot(
        timestamp=timestamp,
        backend=backend,
        healthy=healthy,
        uptime_s=uptime_s,
        bytes_read=bytes_read,
        bytes_written=bytes_written,
        clients_24h=clients_24h,
        details={"version": "0.4.8.12"} if details is None else details,
        problems=problems,
    )


def _utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=UTC)


def test_default_db_path_uses_xdg_data_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert default_db_path() == tmp_path / "xdg" / "bridgewatch" / "history.db"


def test_default_db_path_falls_back_to_local_share(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert (
        default_db_path()
        == tmp_path / ".local" / "share" / "bridgewatch" / "history.db"
    )


def test_store_creates_folders_schema_version_and_index(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "data" / "history.db"
    store = Store(db_path)
    store.close()

    assert db_path.exists()
    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"snapshots", "schema_version", "alerts"} <= tables
        version = conn.execute("SELECT version FROM schema_version").fetchone()
        assert version == (2,)
        indexes = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' "
            "AND tbl_name = 'snapshots'"
        ).fetchall()
        assert any("backend" in row[0] for row in indexes)
    finally:
        conn.close()


def test_store_round_trip_stores_epoch_and_json(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    store = Store(db_path)
    timestamp = datetime(2026, 12, 21, 12, 34, 56, 500_000, tzinfo=UTC)
    snapshot = _snapshot(
        timestamp,
        healthy=False,
        bytes_read=None,
        bytes_written=2048,
        details={"bootstrap_phase": "Done"},
        problems=("bootstrap at 50%",),
    )
    store.insert(snapshot)

    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT timestamp, details, problems FROM snapshots"
        ).fetchone()
    finally:
        conn.close()
    assert row == (
        int(timestamp.timestamp()),
        json.dumps({"bootstrap_phase": "Done"}),
        json.dumps(["bootstrap at 50%"]),
    )

    loaded = store.snapshots_since(_utc(2026, 12, 21))
    store.close()
    assert len(loaded) == 1
    assert loaded[0].timestamp == datetime.fromtimestamp(
        int(timestamp.timestamp()), UTC
    )
    assert loaded[0].healthy is False
    assert loaded[0].bytes_read is None
    assert loaded[0].bytes_written == 2048
    assert loaded[0].details == {"bootstrap_phase": "Done"}
    assert loaded[0].problems == ("bootstrap at 50%",)


def test_snapshots_since_includes_last_baseline_per_backend(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(_utc(2026, 12, 21, 8), backend="tor"))
    store.insert(_snapshot(_utc(2026, 12, 21, 9), backend="tor"))
    store.insert(_snapshot(_utc(2026, 12, 21, 10), backend="tor"))
    store.insert(_snapshot(_utc(2026, 12, 21, 9), backend="other"))

    rows = store.snapshots_since(_utc(2026, 12, 21, 10))
    store.close()

    assert [(row.backend, row.timestamp.hour) for row in rows] == [
        ("tor", 9),
        ("other", 9),
        ("tor", 10),
    ]


def test_prune_before_deletes_only_older_rows(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(_utc(2026, 12, 1)))
    store.insert(_snapshot(_utc(2026, 12, 10)))
    store.insert(_snapshot(_utc(2026, 12, 20)))

    deleted = store.prune_before(_utc(2026, 12, 15))
    remaining = store.snapshots_since(_utc(2026, 1, 1))
    store.close()

    assert deleted == 2
    assert [row.timestamp.day for row in remaining] == [20]


def test_aggregate_days_sums_increases_and_peak() -> None:
    snapshots = [
        _snapshot(_utc(2026, 12, 21, 1), bytes_read=1000, bytes_written=100),
        _snapshot(
            _utc(2026, 12, 21, 2),
            healthy=False,
            bytes_read=1500,
            bytes_written=150,
            clients_24h=5,
        ),
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 21, 23),
    )

    assert len(days) == 1
    day = days[0]
    assert day.day == date(2026, 12, 21)
    assert day.bytes_read == 500
    assert day.bytes_written == 50
    assert day.peak_clients_24h == 5
    assert day.healthy_checks == 1
    assert day.checks == 2


def test_aggregate_days_counts_counter_reset_as_new_value() -> None:
    snapshots = [
        _snapshot(_utc(2026, 12, 21, 1), bytes_read=10000, bytes_written=500),
        _snapshot(_utc(2026, 12, 21, 2), bytes_read=300, bytes_written=700),
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 21, 23),
    )

    assert days[0].bytes_read == 300
    assert days[0].bytes_written == 200


def test_aggregate_days_counts_bytes_from_scratch_after_uptime_restart() -> None:
    five_mb = 5_000_000
    eight_mb = 8_000_000
    snapshots = [
        _snapshot(_utc(2026, 12, 21, 1), uptime_s=600, bytes_read=five_mb),
        _snapshot(_utc(2026, 12, 21, 2), uptime_s=300, bytes_read=eight_mb),
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 21, 23),
    )

    assert days[0].bytes_read == eight_mb


def test_aggregate_days_skips_none_readings() -> None:
    snapshots = [
        _snapshot(_utc(2026, 12, 21, 1), bytes_read=1000, bytes_written=100),
        _snapshot(_utc(2026, 12, 21, 2), bytes_read=None, bytes_written=None),
        _snapshot(_utc(2026, 12, 21, 3), bytes_read=1200, bytes_written=100),
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 21, 23),
    )

    assert days[0].bytes_read == 200
    assert days[0].bytes_written == 0


def test_aggregate_days_returns_none_when_day_has_no_byte_counters() -> None:
    snapshots = [
        _snapshot(
            _utc(2026, 12, 21, 1),
            backend="pi",
            bytes_read=None,
            bytes_written=None,
            clients_24h=None,
        )
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 21, 23),
    )

    assert days[0].bytes_read is None
    assert days[0].bytes_written is None


def test_aggregate_days_skips_day_with_no_data() -> None:
    snapshots = [
        _snapshot(_utc(2026, 12, 21, 10), bytes_read=1000),
        _snapshot(_utc(2026, 12, 23, 10), bytes_read=1500),
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 23, 23),
    )

    assert [(day.day, day.bytes_read) for day in days] == [
        (date(2026, 12, 21), 0),
        (date(2026, 12, 23), 500),
    ]


def test_aggregate_days_splits_by_local_day_and_uses_previous_day_baseline() -> None:
    snapshots = [
        _snapshot(_utc(2026, 12, 21, 23, 30), bytes_read=1000),
        _snapshot(_utc(2026, 12, 22, 0, 30), bytes_read=1300),
    ]

    days = aggregate_days(
        snapshots,
        window_start=_utc(2026, 12, 21),
        now=_utc(2026, 12, 22, 12),
    )

    assert [(day.day, day.bytes_read) for day in days] == [
        (date(2026, 12, 21), 0),
        (date(2026, 12, 22), 300),
    ]


def _traffic_warnings(snapshots: list[Snapshot], *, now: datetime) -> list[str]:
    return format_no_traffic_warnings(no_traffic_warnings(snapshots, now=now))


def test_warning_when_healthy_for_24h_without_byte_increase() -> None:
    now = _utc(2026, 12, 22, 12)
    snapshots = [
        _snapshot(now - timedelta(hours=25), bytes_read=1000, bytes_written=100),
        _snapshot(now - timedelta(hours=12), bytes_read=1000, bytes_written=100),
        _snapshot(now - timedelta(hours=1), bytes_read=1000, bytes_written=100),
    ]

    warnings = _traffic_warnings(snapshots, now=now)

    assert len(warnings) == 1
    assert warnings[0].startswith("tor:")
    assert "bytes did not increase" in warnings[0]


def test_no_warning_with_less_than_24h_of_data() -> None:
    now = _utc(2026, 12, 22, 12)
    snapshots = [
        _snapshot(now - timedelta(hours=10), bytes_read=1000, bytes_written=100),
        _snapshot(now - timedelta(hours=1), bytes_read=1000, bytes_written=100),
    ]

    assert _traffic_warnings(snapshots, now=now) == []


def test_no_warning_when_uptime_restarted_with_same_bytes() -> None:
    now = _utc(2026, 12, 22, 12)
    snapshots = [
        _snapshot(
            now - timedelta(hours=25),
            uptime_s=3600,
            bytes_read=1000,
            bytes_written=100,
        ),
        _snapshot(
            now - timedelta(hours=1),
            uptime_s=60,
            bytes_read=1000,
            bytes_written=100,
        ),
    ]

    assert _traffic_warnings(snapshots, now=now) == []


def test_no_warning_when_bytes_increased() -> None:
    now = _utc(2026, 12, 22, 12)
    snapshots = [
        _snapshot(now - timedelta(hours=25), bytes_read=1000, bytes_written=100),
        _snapshot(now - timedelta(hours=1), bytes_read=1500, bytes_written=100),
    ]

    assert _traffic_warnings(snapshots, now=now) == []


def test_no_warning_when_recent_check_is_unhealthy() -> None:
    now = _utc(2026, 12, 22, 12)
    snapshots = [
        _snapshot(now - timedelta(hours=25), bytes_read=1000, bytes_written=100),
        _snapshot(
            now - timedelta(hours=1),
            healthy=False,
            bytes_read=1000,
            bytes_written=100,
        ),
    ]

    assert _traffic_warnings(snapshots, now=now) == []


def _create_v1_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    conn.execute("INSERT INTO schema_version (version) VALUES (1)")
    conn.execute(
        "CREATE TABLE snapshots ("
        "id INTEGER PRIMARY KEY, timestamp INTEGER NOT NULL, "
        "backend TEXT NOT NULL, healthy INTEGER NOT NULL, "
        "uptime_s INTEGER, bytes_read INTEGER, bytes_written INTEGER, "
        "clients_24h INTEGER, details TEXT NOT NULL, problems TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE INDEX idx_snapshots_backend_timestamp ON snapshots (backend, timestamp)"
    )
    conn.execute(
        "INSERT INTO snapshots (timestamp, backend, healthy, uptime_s, "
        "bytes_read, bytes_written, clients_24h, details, problems) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (1766399696, "tor", 1, 3600, 1000, 100, 3, "{}", "[]"),
    )
    conn.commit()
    conn.close()


def test_store_migrates_schema_v1_and_keeps_snapshots(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    _create_v1_db(db_path)

    store = Store(db_path)
    alerts = store.list_alerts()
    rows = store.snapshots_since(_utc(2000, 1, 1))
    store.close()

    assert alerts == []
    assert len(rows) == 1
    assert rows[0].backend == "tor"
    assert rows[0].bytes_read == 1000

    conn = sqlite3.connect(db_path)
    try:
        version = conn.execute("SELECT version FROM schema_version").fetchone()
        assert version == (2,)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "alerts" in tables
        count = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()
        assert count == (1,)
    finally:
        conn.close()


def test_store_refuses_unknown_schema_version(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
    conn.execute("INSERT INTO schema_version (version) VALUES (99)")
    conn.commit()
    conn.close()

    with pytest.raises(sqlite3.DatabaseError, match="unsupported schema version: 99"):
        Store(db_path)


def test_store_alert_rows_upsert_list_and_delete(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.upsert_alert(AlertRow("tor", "no_traffic", 100, 100))
    store.upsert_alert(AlertRow("all", "no_data", 200, 200))
    store.upsert_alert(AlertRow("tor", "no_traffic", 100, 300))

    assert store.list_alerts() == [
        AlertRow("all", "no_data", 200, 200),
        AlertRow("tor", "no_traffic", 100, 300),
    ]

    store.delete_alert("tor", "no_traffic")
    assert store.list_alerts() == [AlertRow("all", "no_data", 200, 200)]
    store.close()


def test_no_traffic_results_report_active_clear_and_unknown() -> None:
    now = _utc(2026, 12, 22, 12)
    snapshots = [
        _snapshot(
            now - timedelta(hours=25), backend="tor", bytes_read=1000, bytes_written=100
        ),
        _snapshot(
            now - timedelta(hours=1), backend="tor", bytes_read=1000, bytes_written=100
        ),
        _snapshot(
            now - timedelta(hours=25), backend="pi", bytes_read=1000, bytes_written=100
        ),
        _snapshot(
            now - timedelta(hours=1), backend="pi", bytes_read=1500, bytes_written=100
        ),
        _snapshot(
            now - timedelta(hours=1),
            backend="short",
            bytes_read=1000,
            bytes_written=100,
        ),
    ]

    results = {
        result.backend: result.state
        for result in no_traffic_warnings(snapshots, now=now)
    }

    assert results == {
        "pi": ConditionState.CLEAR,
        "short": ConditionState.UNKNOWN,
        "tor": ConditionState.ACTIVE,
    }
