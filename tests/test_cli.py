import json
import logging
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import typer
from fakes import FakeSender
from typer.core import TyperCommand
from typer.testing import CliRunner, Result

from bridgewatch import __version__
from bridgewatch.alerts import AlertSendError
from bridgewatch.backends.base import Snapshot
from bridgewatch.cli import _enable_debug_logging, app
from bridgewatch.store import AlertRow, Store

runner = CliRunner()
ALERT_TOPIC = "verysecrettopic123"
ALERT_TOKEN = "verysecrettoken456"


def _write_config(home: Path, text: str) -> None:
    config_dir = home / ".config" / "bridgewatch"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.toml").write_text(text, encoding="utf-8")


def _invoke(args: list[str], home: Path) -> Result:
    return runner.invoke(
        app,
        args,
        env={
            "HOME": str(home),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "COLUMNS": "200",
        },
    )


def _snapshot() -> Snapshot:
    return Snapshot(
        timestamp=datetime(2026, 12, 21, 12, 34, 56, tzinfo=UTC),
        backend="tor",
        healthy=True,
        uptime_s=273600,
        bytes_read=1288490189,
        bytes_written=2048,
        clients_24h=24,
        details={"version": "0.4.8.12"},
        problems=(),
    )


def _db_path(home: Path) -> Path:
    return home / ".local" / "share" / "bridgewatch" / "history.db"


def _seed_store(home: Path, snapshots: list[Snapshot]) -> None:
    store = Store(_db_path(home))
    for snapshot in snapshots:
        store.insert(snapshot)
    store.close()


def _write_alert_config(home: Path) -> None:
    _write_config(
        home,
        "[alert]\n"
        'ntfy_url = "https://ntfy.example"\n'
        f'topic = "{ALERT_TOPIC}"\n'
        f'token = "{ALERT_TOKEN}"\n',
    )


def _seed_no_traffic_active(home: Path, now: datetime) -> None:
    _seed_store(
        home,
        [
            replace(
                _snapshot(),
                timestamp=now - timedelta(hours=25),
                bytes_read=1000,
                bytes_written=100,
            ),
            replace(
                _snapshot(),
                timestamp=now - timedelta(hours=1),
                bytes_read=1000,
                bytes_written=100,
            ),
        ],
    )


def _install_fake_sender(monkeypatch: pytest.MonkeyPatch, sender: FakeSender) -> None:
    monkeypatch.setattr("bridgewatch.cli.NtfySender", lambda _config: sender)


def _install_fake_backend(monkeypatch: pytest.MonkeyPatch, snapshot: Snapshot) -> None:
    class FakeBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            return snapshot

        def applicable(self) -> bool:
            return True

    monkeypatch.setattr("bridgewatch.cli.TorBackend", FakeBackend)
    _install_fake_pi(monkeypatch, applicable=False)


def _install_fake_pi(
    monkeypatch: pytest.MonkeyPatch,
    *,
    snapshot: Snapshot | None = None,
    applicable: bool = True,
) -> None:
    class FakePiBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            assert snapshot is not None
            return snapshot

        def applicable(self) -> bool:
            return applicable

        def check_available(self) -> str | None:
            return None if snapshot is not None else "vcgencmd unavailable"

    monkeypatch.setattr("bridgewatch.cli.PiBackend", FakePiBackend)


def _install_fake_tor(
    monkeypatch: pytest.MonkeyPatch, backend_cls: type, *, pi_applicable: bool = False
) -> None:
    monkeypatch.setattr("bridgewatch.cli.TorBackend", backend_cls)
    _install_fake_pi(monkeypatch, applicable=pi_applicable)


def test_version_exits_zero() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_debug_flag_is_global() -> None:
    result = runner.invoke(app, ["--debug", "version"])
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_debug_logging_writes_to_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    ctx = typer.Context(TyperCommand("bridgewatch"))
    _enable_debug_logging(ctx)
    logger = logging.getLogger("bridgewatch.backends.tor")
    logger.debug("GETINFO uptime=86400")
    ctx.close()

    captured = capsys.readouterr()
    assert "DEBUG bridgewatch.backends.tor: GETINFO uptime=86400" in captured.err
    assert captured.out == ""


def test_debug_logging_redacts_plain_messages(
    capsys: pytest.CaptureFixture[str],
) -> None:
    ctx = typer.Context(TyperCommand("bridgewatch"))
    _enable_debug_logging(ctx)
    logger = logging.getLogger("bridgewatch")
    logger.debug("ip 192.0.2.10")
    ctx.close()

    captured = capsys.readouterr()
    assert "DEBUG bridgewatch: ip [REDACTED_IP]" in captured.err
    assert "192.0.2.10" not in captured.err
    assert captured.out == ""


def test_status_permission_error_exits_two(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("permission checks do not apply as root")
    home = tmp_path / "home"
    home.mkdir()
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        _write_config(home, f'[tor]\ncontrol_socket = "{locked / "control"}"\n')
        result = _invoke(["status", "--backend", "tor"], home)
    finally:
        locked.chmod(0o700)

    assert result.exit_code == 2
    assert "debian-tor" in result.output


def test_detect_exits_one_when_no_backend_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    missing = tmp_path / "missing.sock"
    _write_config(home, f'[tor]\ncontrol_socket = "{missing}"\n')
    _install_fake_pi(monkeypatch, applicable=False)

    result = _invoke(["detect"], home)

    assert result.exit_code == 1
    assert "tor: not available" in result.output


@pytest.mark.parametrize(
    "args", [["status"], ["detect"], ["alert"]], ids=["status", "detect", "alert"]
)
def test_config_error_exits_two(tmp_path: Path, args: list[str]) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_config(home, "[tor\nbroken")

    result = _invoke(args, home)

    assert result.exit_code == 2
    assert "Config error" in result.output


def test_config_error_with_json_json_keeps_stdout_empty(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_config(home, "[tor\nbroken")

    result = _invoke(["status", "--format", "json"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Config error" in result.stderr


def test_status_table_healthy_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _install_fake_backend(monkeypatch, _snapshot())

    result = _invoke(["status"], home)

    assert result.exit_code == 0
    assert "tor  ✔ healthy" in result.stdout
    assert "3d 4h" in result.stdout
    assert "1.2 GiB" in result.stdout


def test_status_table_unhealthy_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    unhealthy = replace(_snapshot(), healthy=False, problems=("bootstrap at 50%",))
    _install_fake_backend(monkeypatch, unhealthy)

    result = _invoke(["status", "--format", "table"], home)

    assert result.exit_code == 1
    assert "tor  ✘ unhealthy" in result.stdout
    assert "✘ bootstrap at 50%" in result.stdout


def test_status_json_healthy_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _install_fake_backend(monkeypatch, _snapshot())

    result = _invoke(["status", "--format", "json"], home)

    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert len(data["snapshots"]) == 1
    snapshot = data["snapshots"][0]
    assert snapshot["timestamp"] == "2026-12-21T12:34:56Z"
    assert snapshot["healthy"] is True
    assert snapshot["uptime_s"] == 273600
    assert snapshot["bytes_read"] == 1288490189


def test_status_json_unhealthy_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    unhealthy = replace(_snapshot(), healthy=False, problems=("bootstrap at 50%",))
    _install_fake_backend(monkeypatch, unhealthy)

    result = _invoke(["status", "--format", "json"], home)

    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["snapshots"][0]["problems"] == ["bootstrap at 50%"]


def test_status_json_keeps_debug_logs_on_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    class LoggingBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            logging.getLogger("bridgewatch.backends.tor").debug("GETINFO uptime=86400")
            return _snapshot()

        def applicable(self) -> bool:
            return True

    _install_fake_tor(monkeypatch, LoggingBackend)

    result = _invoke(["--debug", "status", "--format", "json"], home)

    assert result.exit_code == 0
    assert len(json.loads(result.stdout)["snapshots"]) == 1
    assert "DEBUG bridgewatch.backends.tor: GETINFO uptime=86400" in result.stderr


def test_status_unexpected_exception_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    class FailingBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            raise RuntimeError("boom")

        def applicable(self) -> bool:
            return True

    _install_fake_tor(monkeypatch, FailingBackend)

    result = _invoke(["status", "--format", "json"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "boom" in result.stderr
    assert "Traceback" not in result.stderr


def test_status_unknown_format_exits_two(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = _invoke(["status", "--format", "xml"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Unknown format" in result.stderr


def test_record_is_quiet_and_keeps_unhealthy_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    unhealthy = replace(_snapshot(), healthy=False, problems=("tor is down",))
    _install_fake_backend(monkeypatch, unhealthy)

    result = _invoke(["record"], home)

    assert result.exit_code == 0
    assert result.stdout == ""
    assert result.stderr == ""
    store = Store(_db_path(home))
    rows = store.snapshots_since(datetime(2000, 1, 1, tzinfo=UTC))
    store.close()
    assert len(rows) == 1
    assert rows[0].healthy is False
    assert rows[0].problems == ("tor is down",)


def test_record_collect_error_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    class FailingBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            raise RuntimeError("boom")

        def applicable(self) -> bool:
            return True

    _install_fake_tor(monkeypatch, FailingBackend)

    result = _invoke(["record"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "boom" in result.stderr
    assert "Traceback" not in result.stderr


def test_record_permission_error_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    class DeniedBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            raise PermissionError("denied")

        def applicable(self) -> bool:
            return True

    _install_fake_tor(monkeypatch, DeniedBackend)

    result = _invoke(["record"], home)

    assert result.exit_code == 2
    assert "debian-tor" in result.stderr


def test_record_write_failure_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _db_path(home).mkdir(parents=True)
    _install_fake_backend(monkeypatch, _snapshot())

    result = _invoke(["record"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "Error" in result.stderr


def test_history_table_shows_today(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    now = datetime.now(UTC)
    first = replace(
        _snapshot(),
        timestamp=now - timedelta(minutes=3),
        bytes_read=1000,
        clients_24h=2,
    )
    second = replace(
        _snapshot(),
        timestamp=now - timedelta(minutes=2),
        healthy=False,
        bytes_read=3048,
        bytes_written=2048,
        clients_24h=7,
    )
    _seed_store(home, [first, second])

    result = _invoke(["history", "--days", "2"], home)

    assert result.exit_code == 0
    assert "tor" in result.stdout
    assert second.timestamp.astimezone().date().isoformat() in result.stdout
    assert "2.0 KiB" in result.stdout
    assert "7" in result.stdout
    assert "50.0%" in result.stdout


def test_history_json_shape(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    now = datetime.now(UTC)
    first = replace(
        _snapshot(),
        timestamp=now - timedelta(minutes=3),
        bytes_read=1000,
        clients_24h=2,
    )
    second = replace(
        _snapshot(),
        timestamp=now - timedelta(minutes=2),
        healthy=False,
        bytes_read=1500,
        clients_24h=7,
    )
    _seed_store(home, [first, second])

    result = _invoke(["history", "--days", "2", "--format", "json"], home)

    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["warnings"] == []
    assert len(data["days"]) == 1
    day = data["days"][0]
    assert day["backend"] == "tor"
    assert day["bytes_read"] == 500
    assert day["peak_clients_24h"] == 7
    assert day["healthy_checks"] == 1
    assert day["checks"] == 2
    assert day["healthy_pct"] == 50.0


def test_history_empty_store(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = _invoke(["history", "--format", "json"], home)

    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"days": [], "warnings": []}


def test_history_invalid_days_exits_two(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = _invoke(["history", "--days", "0"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "at least 1" in result.stderr


def test_history_warns_when_healthy_without_traffic(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    now = datetime.now(UTC)
    _seed_store(
        home,
        [
            replace(
                _snapshot(),
                timestamp=now - timedelta(hours=25),
                bytes_read=1000,
                bytes_written=100,
            ),
            replace(
                _snapshot(),
                timestamp=now - timedelta(hours=1),
                bytes_read=1000,
                bytes_written=100,
            ),
        ],
    )

    result = _invoke(["history", "--format", "json"], home)

    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert len(data["warnings"]) == 1
    assert "bytes did not increase" in data["warnings"][0]


def test_prune_prints_deleted_count(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    now = datetime.now(UTC)
    _seed_store(
        home,
        [
            replace(_snapshot(), timestamp=now - timedelta(days=100)),
            replace(_snapshot(), timestamp=now - timedelta(days=1)),
        ],
    )

    result = _invoke(["prune", "--keep-days", "90"], home)

    assert result.exit_code == 0
    assert "Deleted 1 snapshots." in result.stdout


def test_prune_invalid_keep_days_exits_two(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = _invoke(["prune", "--keep-days", "0"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "at least 1" in result.stderr


def test_status_all_skips_non_applicable_pi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _install_fake_backend(monkeypatch, _snapshot())

    result = _invoke(["status"], home)

    assert result.exit_code == 0
    assert "tor  ✔ healthy" in result.stdout
    assert "pi" not in result.stdout
    assert result.stderr == ""


def test_status_all_tor_socket_missing_and_pi_healthy_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    missing = tmp_path / "missing.sock"
    _write_config(home, f'[tor]\ncontrol_socket = "{missing}"\n')
    pi_snapshot = replace(_snapshot(), backend="pi", bytes_read=None, clients_24h=None)
    _install_fake_pi(monkeypatch, snapshot=pi_snapshot)

    result = _invoke(["status", "--backend", "all"], home)

    assert result.exit_code == 1
    assert "tor  ✘ unhealthy" in result.stdout
    assert "does not exist" in result.stdout
    assert "pi  ✔ healthy" in result.stdout


def test_status_backend_pi_collects_pi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    pi_snapshot = replace(_snapshot(), backend="pi", bytes_read=None, clients_24h=None)
    _install_fake_pi(monkeypatch, snapshot=pi_snapshot)

    result = _invoke(["status", "--backend", "pi"], home)

    assert result.exit_code == 0
    assert "pi  ✔ healthy" in result.stdout
    assert "tor" not in result.stdout


def test_record_stores_pi_when_applicable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _install_fake_backend(monkeypatch, _snapshot())
    pi_snapshot = replace(_snapshot(), backend="pi", bytes_read=None, clients_24h=None)
    _install_fake_pi(monkeypatch, snapshot=pi_snapshot, applicable=True)

    result = _invoke(["record"], home)

    assert result.exit_code == 0
    store = Store(_db_path(home))
    rows = store.snapshots_since(datetime(2000, 1, 1, tzinfo=UTC))
    store.close()
    assert sorted(row.backend for row in rows) == ["pi", "tor"]


def test_record_keeps_going_when_one_backend_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    class FailingBackend:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def collect(self) -> Snapshot:
            raise RuntimeError("boom")

        def applicable(self) -> bool:
            return True

    pi_snapshot = replace(_snapshot(), backend="pi", bytes_read=None, clients_24h=None)
    _install_fake_tor(monkeypatch, FailingBackend)
    _install_fake_pi(monkeypatch, snapshot=pi_snapshot, applicable=True)

    result = _invoke(["record"], home)

    assert result.exit_code == 2
    assert "boom" in result.stderr
    assert "Traceback" not in result.stderr
    store = Store(_db_path(home))
    rows = store.snapshots_since(datetime(2000, 1, 1, tzinfo=UTC))
    store.close()
    assert [row.backend for row in rows] == ["pi"]


def test_status_all_with_no_applicable_backends_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    class NotApplicableTor:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def applicable(self) -> bool:
            return False

    _install_fake_tor(monkeypatch, NotApplicableTor, pi_applicable=False)

    result = _invoke(["status", "--backend", "all"], home)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "no applicable backends on this machine" in result.stderr


def test_history_table_shows_dash_for_missing_byte_counters(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    now = datetime.now(UTC)
    _seed_store(
        home,
        [
            replace(
                _snapshot(),
                backend="pi",
                timestamp=now - timedelta(minutes=2),
                bytes_read=None,
                bytes_written=None,
                clients_24h=None,
            )
        ],
    )

    result = _invoke(["history", "--days", "2"], home)

    assert result.exit_code == 0
    assert "pi" in result.stdout
    assert "-" in result.stdout


def test_history_json_keeps_null_byte_counters(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    now = datetime.now(UTC)
    _seed_store(
        home,
        [
            replace(
                _snapshot(),
                backend="pi",
                timestamp=now - timedelta(minutes=2),
                bytes_read=None,
                bytes_written=None,
                clients_24h=None,
            )
        ],
    )

    result = _invoke(["history", "--days", "2", "--format", "json"], home)

    assert result.exit_code == 0
    day = json.loads(result.stdout)["days"][0]
    assert day["backend"] == "pi"
    assert day["bytes_read"] is None
    assert day["bytes_written"] is None


def test_alert_without_alert_config_prints_disabled_and_exits_zero(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = _invoke(["alert"], home)

    assert result.exit_code == 0
    assert result.stdout.strip() == "Alerts disabled: no [alert] section in config."
    assert result.stderr == ""
    assert not _db_path(home).exists()


def test_alert_test_without_alert_config_exits_two(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = _invoke(["alert", "--test"], home)

    assert result.exit_code == 2
    assert "not configured" in result.stderr


def test_alert_test_sends_one_message_and_keeps_alerts_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_alert_config(home)
    store = Store(_db_path(home))
    row = AlertRow("tor", "no_traffic", 100, 100)
    store.upsert_alert(row)
    store.close()
    sender = FakeSender()
    _install_fake_sender(monkeypatch, sender)

    result = _invoke(["alert", "--test"], home)

    assert result.exit_code == 0
    assert result.stdout == ""
    assert result.stderr == ""
    assert sender.sent == [("home server", "home server: test alert")]
    store = Store(_db_path(home))
    assert store.list_alerts() == [row]
    store.close()


def test_alert_test_failure_exits_two_and_hides_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_alert_config(home)
    sender = FakeSender(AlertSendError(f"send failed: {ALERT_TOPIC} {ALERT_TOKEN}"))
    _install_fake_sender(monkeypatch, sender)

    result = _invoke(["--debug", "alert", "--test"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert ALERT_TOPIC not in result.output
    assert ALERT_TOKEN not in result.output
    assert "Error:" in result.stderr


def test_alert_start_sends_and_writes_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_alert_config(home)
    _seed_no_traffic_active(home, datetime.now(UTC))
    sender = FakeSender()
    _install_fake_sender(monkeypatch, sender)

    result = _invoke(["alert"], home)

    assert result.exit_code == 0
    assert result.stdout == ""
    assert result.stderr == ""
    assert sender.sent == [("home server", "home server: no traffic for 24 hours")]
    store = Store(_db_path(home))
    rows = store.list_alerts()
    store.close()
    assert len(rows) == 1
    assert rows[0].backend == "tor"
    assert rows[0].condition == "no_traffic"


def test_alert_send_failure_exits_two_hides_secrets_and_leaves_no_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_alert_config(home)
    _seed_no_traffic_active(home, datetime.now(UTC))
    sender = FakeSender(AlertSendError(f"send failed: {ALERT_TOPIC} {ALERT_TOKEN}"))
    _install_fake_sender(monkeypatch, sender)

    result = _invoke(["--debug", "alert"], home)

    assert result.exit_code == 2
    assert result.stdout == ""
    assert ALERT_TOPIC not in result.output
    assert ALERT_TOKEN not in result.output
    assert "Error:" in result.stderr
    store = Store(_db_path(home))
    assert store.list_alerts() == []
    store.close()
