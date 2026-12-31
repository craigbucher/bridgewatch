"""Tests for alert conditions, decisions, messages, and ntfy sending."""

import re
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

import pytest
from fakes import FakeSender

from bridgewatch.alerts import (
    LABELS,
    TITLE,
    AlertKind,
    AlertSendError,
    NtfySender,
    format_message,
    run_alerts,
    scrub,
)
from bridgewatch.backends.base import Snapshot
from bridgewatch.config import AlertConfig
from bridgewatch.store import AlertRow, Store

NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)
CONFIG = AlertConfig(
    ntfy_url="https://ntfy.example",
    topic="secret-topic",
    token="secret-token",
)


def _snapshot(
    timestamp: datetime,
    *,
    backend: str = "tor",
    healthy: bool = True,
    uptime_s: int | None = 3600,
    bytes_read: int | None = 1000,
    bytes_written: int | None = 100,
) -> Snapshot:
    return Snapshot(
        timestamp=timestamp,
        backend=backend,
        healthy=healthy,
        uptime_s=uptime_s,
        bytes_read=bytes_read,
        bytes_written=bytes_written,
        clients_24h=None,
        details={},
        problems=(),
    )


def _insert_no_traffic_active(store: Store, now: datetime) -> None:
    store.insert(
        _snapshot(
            now - timedelta(hours=25),
            bytes_read=1000,
            bytes_written=100,
        )
    )
    store.insert(
        _snapshot(
            now - timedelta(hours=1),
            bytes_read=1000,
            bytes_written=100,
        )
    )


def _epoch(timestamp: datetime) -> int:
    return int(timestamp.timestamp())


def test_start_sends_once_and_inserts_row(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    _insert_no_traffic_active(store, NOW)
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: no traffic for 24 hours")]
    assert store.list_alerts() == [
        AlertRow("tor", "no_traffic", _epoch(NOW), _epoch(NOW))
    ]
    store.close()


def test_persisting_condition_does_not_resend_within_24h(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    _insert_no_traffic_active(store, NOW)
    row = AlertRow(
        "tor",
        "no_traffic",
        _epoch(NOW) - 10 * 3600,
        _epoch(NOW) - 3600,
    )
    store.upsert_alert(row)
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == []
    assert store.list_alerts() == [row]
    store.close()


def test_persisting_condition_reminds_after_24h(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    _insert_no_traffic_active(store, NOW)
    first_seen = _epoch(NOW) - 2 * 86400
    store.upsert_alert(
        AlertRow(
            "tor",
            "no_traffic",
            first_seen,
            _epoch(NOW) - 86400,
        )
    )
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: no traffic for 24 hours")]
    assert store.list_alerts() == [
        AlertRow("tor", "no_traffic", first_seen, _epoch(NOW))
    ]
    store.close()


def test_clear_sends_resolved_and_deletes_row(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=25), bytes_read=1000))
    store.insert(_snapshot(NOW - timedelta(hours=1), bytes_read=1500))
    store.upsert_alert(
        AlertRow(
            "tor",
            "no_traffic",
            _epoch(NOW) - 86400,
            _epoch(NOW) - 3600,
        )
    )
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [
        ("home server", "home server: no traffic for 24 hours resolved")
    ]
    assert store.list_alerts() == []
    store.close()


def test_clear_without_row_sends_nothing(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=25), bytes_read=1000))
    store.insert(_snapshot(NOW - timedelta(hours=1), bytes_read=1500))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == []
    assert store.list_alerts() == []
    store.close()


def test_alert_row_with_no_recent_snapshots_sends_no_resolved(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "history.db")
    row = AlertRow(
        "tor",
        "no_traffic",
        _epoch(NOW) - 86400,
        _epoch(NOW) - 3600,
    )
    store.upsert_alert(row)
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == []
    assert store.list_alerts() == [row]
    store.close()


def test_alert_row_with_only_old_snapshots_sends_no_resolved(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=25), bytes_read=1000))
    row_no_data = AlertRow(
        "all",
        "no_data",
        _epoch(NOW) - 2 * 3600,
        _epoch(NOW) - 3600,
    )
    row_no_traffic = AlertRow(
        "tor",
        "no_traffic",
        _epoch(NOW) - 2 * 3600,
        _epoch(NOW) - 3600,
    )
    store.upsert_alert(row_no_data)
    store.upsert_alert(row_no_traffic)
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == []
    assert store.list_alerts() == [row_no_data, row_no_traffic]
    store.close()


def test_missing_label_refuses_to_send_and_writes_nothing(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=25), backend="other"))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="other"))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert len(errors) == 1
    assert "missing label" in errors[0]
    assert CONFIG.topic not in errors[0]
    assert CONFIG.token not in errors[0]
    assert sender.sent == []
    assert store.list_alerts() == []
    store.close()


def test_send_failure_on_start_leaves_no_row(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    _insert_no_traffic_active(store, NOW)
    sender = FakeSender(AlertSendError("send failed: HTTP 500"))

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert len(errors) == 1
    assert "HTTP 500" in errors[0]
    assert sender.sent == []
    assert store.list_alerts() == []
    store.close()


def test_send_failure_on_resolve_keeps_row(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=25), bytes_read=1000))
    store.insert(_snapshot(NOW - timedelta(hours=1), bytes_read=1500))
    row = AlertRow(
        "tor",
        "no_traffic",
        _epoch(NOW) - 86400,
        _epoch(NOW) - 3600,
    )
    store.upsert_alert(row)
    sender = FakeSender(AlertSendError("send failed: HTTP 500"))

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert len(errors) == 1
    assert store.list_alerts() == [row]
    store.close()


def test_send_failure_scrubs_topic_and_token(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    _insert_no_traffic_active(store, NOW)
    sender = FakeSender(
        AlertSendError(f"send failed for {CONFIG.topic} with {CONFIG.token}")
    )

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert len(errors) == 1
    assert CONFIG.topic not in errors[0]
    assert CONFIG.token not in errors[0]
    store.close()


def test_no_data_starts_when_newest_snapshot_is_old(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=3)))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: no recent checks")]
    assert store.list_alerts() == [AlertRow("all", "no_data", _epoch(NOW), _epoch(NOW))]
    store.close()


def test_no_data_resolves_when_a_new_snapshot_arrives(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(minutes=10)))
    store.upsert_alert(
        AlertRow(
            "all",
            "no_data",
            _epoch(NOW) - 2 * 86400,
            _epoch(NOW) - 3600,
        )
    )
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: no recent checks resolved")]
    assert store.list_alerts() == []
    store.close()


def test_pi_reboot_sends_one_server_rebooted_message(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=2), backend="pi", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="pi", uptime_s=60))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: server rebooted")]
    assert store.list_alerts() == [
        AlertRow("pi", "restarted", _epoch(NOW - timedelta(hours=1)), 2)
    ]
    store.close()


def test_tor_restart_sends_one_service_restarted_message(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=3), backend="tor", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="tor", uptime_s=60))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: service restarted")]
    assert store.list_alerts() == [
        AlertRow("tor", "restarted", _epoch(NOW - timedelta(hours=1)), 2)
    ]
    store.close()


def _insert_pair(
    store: Store,
    timestamp: datetime,
    *,
    pi_uptime: int | None,
    tor_uptime: int | None,
    tor_first: bool,
) -> None:
    """Insert one record run, in _backends() order (tor then pi) or reversed."""
    entries = (
        ("tor", tor_uptime),
        ("pi", pi_uptime),
    )
    if not tor_first:
        entries = tuple(reversed(entries))
    for backend, uptime in entries:
        store.insert(_snapshot(timestamp, backend=backend, uptime_s=uptime))


@pytest.mark.parametrize("tor_first", [True, False])
def test_pi_reboot_suppresses_matching_tor_restart(
    tmp_path: Path, *, tor_first: bool
) -> None:
    store = Store(tmp_path / "history.db")
    before = NOW - timedelta(hours=2)
    after = NOW - timedelta(hours=1)
    _insert_pair(store, before, pi_uptime=10000, tor_uptime=9000, tor_first=tor_first)
    _insert_pair(store, after, pi_uptime=30, tor_uptime=20, tor_first=tor_first)
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: server rebooted")]
    assert store.list_alerts() == [
        AlertRow("pi", "restarted", _epoch(after), 4 if tor_first else 3),
        AlertRow("tor", "restarted", _epoch(after), 3 if tor_first else 4),
    ]
    store.close()


@pytest.mark.parametrize("tor_first", [True, False])
def test_delayed_tor_restart_after_clock_jump_is_still_suppressed(
    tmp_path: Path, *, tor_first: bool
) -> None:
    store = Store(tmp_path / "history.db")
    before = NOW - timedelta(hours=3)
    boot = NOW - timedelta(hours=2)
    jumped = NOW + timedelta(hours=1)
    _insert_pair(store, before, pi_uptime=10000, tor_uptime=9000, tor_first=tor_first)
    _insert_pair(store, boot, pi_uptime=10, tor_uptime=None, tor_first=tor_first)
    # The Pi reading from the boot run (10s) would not suppress the Tor
    # restart (20s uptime). Only the same-run Pi reading (40s) does.
    _insert_pair(store, jumped, pi_uptime=40, tor_uptime=20, tor_first=tor_first)
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: server rebooted")]
    assert store.list_alerts() == [
        AlertRow("pi", "restarted", _epoch(boot), 4 if tor_first else 3),
        AlertRow("tor", "restarted", _epoch(jumped), 5 if tor_first else 6),
    ]
    store.close()


def test_second_restart_sends_again_within_24h(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=4), backend="tor", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=3), backend="tor", uptime_s=100))
    first_now = NOW - timedelta(hours=2)
    sender = FakeSender()

    first_errors = run_alerts(store, CONFIG, sender, first_now)

    assert first_errors == []
    assert sender.sent == [("home server", "home server: service restarted")]

    store.insert(_snapshot(NOW - timedelta(hours=1), backend="tor", uptime_s=50))
    second_errors = run_alerts(store, CONFIG, sender, NOW)

    assert second_errors == []
    assert sender.sent == [
        ("home server", "home server: service restarted"),
        ("home server", "home server: service restarted"),
    ]
    assert store.list_alerts() == [
        AlertRow("tor", "restarted", _epoch(NOW - timedelta(hours=1)), 3)
    ]
    store.close()


def test_restart_is_not_sent_again_on_next_run(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=2), backend="pi", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="pi", uptime_s=60))
    sender = FakeSender()

    run_alerts(store, CONFIG, sender, NOW)
    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: server rebooted")]
    store.close()


def test_restart_detects_drop_across_none_uptime(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=3), backend="tor", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=2), backend="tor", uptime_s=None))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="tor", uptime_s=60))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: service restarted")]
    store.close()


def test_restart_needs_two_readings_with_uptime(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=2), backend="tor", uptime_s=None))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="tor", uptime_s=60))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == []
    assert store.list_alerts() == []
    store.close()


def test_restart_with_earlier_post_reboot_timestamp_is_detected(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="pi", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=6), backend="pi", uptime_s=30))
    sender = FakeSender()

    errors = run_alerts(store, CONFIG, sender, NOW)

    assert errors == []
    assert sender.sent == [("home server", "home server: server rebooted")]
    assert store.list_alerts() == [
        AlertRow("pi", "restarted", _epoch(NOW - timedelta(hours=6)), 2)
    ]
    store.close()


def test_failed_restart_send_retries_on_next_run(tmp_path: Path) -> None:
    store = Store(tmp_path / "history.db")
    store.insert(_snapshot(NOW - timedelta(hours=2), backend="tor", uptime_s=10000))
    store.insert(_snapshot(NOW - timedelta(hours=1), backend="tor", uptime_s=60))
    failing = FakeSender(AlertSendError("send failed: HTTP 500"))

    first_errors = run_alerts(store, CONFIG, failing, NOW)

    assert len(first_errors) == 1
    assert store.list_alerts() == []

    sender = FakeSender()
    second_errors = run_alerts(store, CONFIG, sender, NOW)

    assert second_errors == []
    assert sender.sent == [("home server", "home server: service restarted")]
    assert store.list_alerts() == [
        AlertRow("tor", "restarted", _epoch(NOW - timedelta(hours=1)), 2)
    ]
    store.close()


def test_messages_never_contain_sensitive_words() -> None:
    words = ("bridge", "bridgewatch", "tor")
    texts = [f"{TITLE} home server: test alert"]
    for label in LABELS.values():
        for kind in AlertKind:
            texts.append(f"{TITLE} {format_message(label, kind)}")
    for text in texts:
        for word in words:
            assert re.search(rf"\b{word}\b", text, re.IGNORECASE) is None


def test_scrub_hides_topic_token_and_redacts_ips() -> None:
    text = f"https://ntfy.example/{CONFIG.topic} Bearer {CONFIG.token} ip 192.0.2.10"

    result = scrub(text, [CONFIG.topic, CONFIG.token])

    assert CONFIG.topic not in result
    assert CONFIG.token not in result
    assert "192.0.2.10" not in result
    assert "[REDACTED]" in result


class _FakeResponse:
    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def test_ntfy_sender_posts_to_topic_url_with_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_urlopen(request: urllib.request.Request, timeout: float) -> _FakeResponse:
        captured["url"] = request.full_url
        captured["headers"] = dict(request.header_items())
        captured["data"] = request.data
        captured["timeout"] = timeout
        return _FakeResponse()

    monkeypatch.setattr("bridgewatch.alerts.urllib.request.urlopen", fake_urlopen)
    config = AlertConfig(
        ntfy_url="https://ntfy.example/",
        topic="secret-topic",
        token="secret-token",
    )

    NtfySender(config).send("home server", "home server: test alert")

    assert captured["url"] == "https://ntfy.example/secret-topic"
    assert captured["headers"] == {
        "Title": "home server",
        "Authorization": "Bearer secret-token",
    }
    assert captured["data"] == b"home server: test alert"
    assert captured["timeout"] == 10.0


def test_ntfy_sender_http_error_hides_url_and_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_urlopen(request: urllib.request.Request, timeout: float) -> _FakeResponse:
        raise urllib.error.HTTPError(
            request.full_url,
            403,
            "Forbidden",
            None,
            None,
        )

    monkeypatch.setattr("bridgewatch.alerts.urllib.request.urlopen", fake_urlopen)
    config = AlertConfig(
        ntfy_url="https://ntfy.example/",
        topic="secret-topic",
        token="secret-token",
    )

    with pytest.raises(AlertSendError) as excinfo:
        NtfySender(config).send("home server", "home server: test alert")

    message = str(excinfo.value)
    assert message == "send failed: HTTP 403"
    assert "secret-topic" not in message
    assert "secret-token" not in message
    assert "ntfy.example" not in message


def test_ntfy_sender_url_error_hides_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_urlopen(request: urllib.request.Request, timeout: float) -> _FakeResponse:
        raise urllib.error.URLError(f"cannot reach {request.full_url}")

    monkeypatch.setattr("bridgewatch.alerts.urllib.request.urlopen", fake_urlopen)
    config = AlertConfig(
        ntfy_url="https://ntfy.example",
        topic="secret-topic",
        token="secret-token",
    )

    with pytest.raises(AlertSendError) as excinfo:
        NtfySender(config).send("home server", "home server: test alert")

    message = str(excinfo.value)
    assert message == "send failed: URLError"
    assert "secret-topic" not in message
    assert "secret-token" not in message
    assert "ntfy.example" not in message
