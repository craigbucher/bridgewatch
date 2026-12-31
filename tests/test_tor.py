"""Tests for TorBackend."""

import logging
import os
from collections.abc import Iterator, Mapping
from dataclasses import FrozenInstanceError
from datetime import timedelta
from pathlib import Path

import pytest
from fakes import FakeController
from stem import ControllerError, SocketError

from bridgewatch.backends.tor import (
    TorBackend,
    _hash_fingerprint,
    _parse_clients_seen,
    _parse_int,
)

TEST_PORT = 12345
FINGERPRINT_HEX = "0123456789ABCDEF0123456789ABCDEF01234567"
# Hard-coded expectation; not computed with hashlib in the test.
FINGERPRINT_SHA1 = "EF473BBC24024AC1D66B318AC96BB31A95FD9A7D"
REACHABILITY_PROBLEM = (
    "ORPort reachability test failed: check the router forwards the ORPort"
)

GOOD_INFO: dict[str, str | None] = {
    "version": "0.4.8.12",
    "uptime": "86400",
    "traffic/read": "1024",
    "traffic/written": "2048",
    "status/bootstrap-phase": 'NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"',
    "status/clients-seen": 'TimeStarted="2026-12-20 00:00:00" CountrySummary=US=16,DE=8',
    "status/reachability-succeeded/or": "1",
    "fingerprint": FINGERPRINT_HEX,
}


class _FailingController(FakeController):
    """Fake controller whose get_info always raises."""

    def __init__(self, error: Exception) -> None:
        super().__init__()
        self._error = error

    def get_info(self, key: str, default: str | None = None) -> str | None:
        raise self._error


def make_backend(
    control_socket: Path,
    info: Mapping[str, str | None] | None = None,
    *,
    obfs4_port: int | None = TEST_PORT,
    probe_ok: bool = True,
) -> tuple[TorBackend, FakeController, list[int]]:
    """Return a backend wired to a fake controller and port probe."""
    controller = FakeController(GOOD_INFO if info is None else info)
    probed: list[int] = []

    def probe(port: int) -> bool:
        probed.append(port)
        return probe_ok

    backend = TorBackend(
        control_socket=str(control_socket),
        obfs4_port=obfs4_port,
        controller_factory=lambda _path: controller,
        port_probe=probe,
    )
    return backend, controller, probed


@pytest.fixture
def socket_path(tmp_path: Path) -> Path:
    path = tmp_path / "control"
    path.write_text("", encoding="utf-8")
    return path


@pytest.fixture
def locked_socket(tmp_path: Path) -> Iterator[Path]:
    if os.geteuid() == 0:
        pytest.skip("permission checks do not apply as root")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        yield locked / "control"
    finally:
        locked.chmod(0o700)


@pytest.fixture
def readonly_socket(tmp_path: Path) -> Iterator[Path]:
    if os.geteuid() == 0:
        pytest.skip("permission checks do not apply as root")
    path = tmp_path / "control"
    path.write_text("", encoding="utf-8")
    path.chmod(0o400)
    try:
        yield path
    finally:
        path.chmod(0o600)


def test_healthy_snapshot(socket_path: Path) -> None:
    backend, controller, probed = make_backend(socket_path)

    snapshot = backend.collect()

    assert snapshot.backend == "tor"
    assert snapshot.healthy is True
    assert snapshot.problems == ()
    assert snapshot.timestamp.utcoffset() == timedelta(0)
    assert snapshot.uptime_s == 86400
    assert snapshot.bytes_read == 1024
    assert snapshot.bytes_written == 2048
    assert snapshot.clients_24h == 24
    assert snapshot.details["countries"] == "US 16, DE 8"
    assert snapshot.details["version"] == "0.4.8.12"
    assert snapshot.details["bootstrap_phase"] == "Done"
    assert "note" not in snapshot.details
    assert snapshot.details["fingerprint_sha1"] == FINGERPRINT_SHA1
    assert FINGERPRINT_HEX not in str(snapshot)
    assert FINGERPRINT_HEX.lower() not in str(snapshot).lower()
    assert controller.close_calls == 1
    assert probed == [TEST_PORT]


def test_uptime_under_three_hours_adds_warming_up_note(socket_path: Path) -> None:
    info = dict(GOOD_INFO)
    info["uptime"] = "7200"
    info["status/reachability-succeeded/or"] = "1"
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.problems == ()
    assert snapshot.details["note"] == "warming up"


@pytest.mark.parametrize(
    ("uptime", "expected_note"),
    [
        pytest.param("10799", "warming up", id="just-under-three-hours"),
        pytest.param("10800", None, id="exactly-three-hours"),
    ],
)
def test_warming_up_note_boundary(
    socket_path: Path, uptime: str, expected_note: str | None
) -> None:
    info = dict(GOOD_INFO)
    info["uptime"] = uptime
    info["status/reachability-succeeded/or"] = "1"
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.problems == ()
    if expected_note is None:
        assert "note" not in snapshot.details
    else:
        assert snapshot.details["note"] == expected_note


def test_negative_uptime_has_no_warming_up_note(socket_path: Path) -> None:
    info = dict(GOOD_INFO)
    info["uptime"] = "-1"
    info["status/reachability-succeeded/or"] = "1"
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.healthy is True
    assert snapshot.uptime_s is None
    assert "note" not in snapshot.details


def test_warming_up_note_does_not_hide_reachability_problem(
    socket_path: Path,
) -> None:
    info = dict(GOOD_INFO)
    info["uptime"] = "7200"
    info["status/reachability-succeeded/or"] = "0"
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert snapshot.details["note"] == "warming up"
    assert snapshot.problems == (REACHABILITY_PROBLEM,)


def test_debug_logging_redacts_raw_getinfo(
    socket_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    info = dict(GOOD_INFO)
    info["status/clients-seen"] = (
        f"Bridge obfs4 192.0.2.10:443 {FINGERPRINT_HEX} cert=secret iat-mode=0"
    )
    backend, _, _ = make_backend(socket_path, info)

    with caplog.at_level(logging.DEBUG, logger="bridgewatch.backends.tor"):
        backend.collect()

    messages = "\n".join(record.getMessage() for record in caplog.records)
    assert "GETINFO uptime=86400" in messages
    assert "GETINFO fingerprint=[REDACTED_FINGERPRINT]" in messages
    assert "GETINFO status/clients-seen=[REDACTED_BRIDGE]" in messages
    for secret in ("192.0.2.10", FINGERPRINT_HEX, "cert=secret"):
        assert secret not in messages


def test_debug_logging_over_redacts_version(
    socket_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    info = dict(GOOD_INFO)
    info["version"] = "0.4.9.18"
    backend, _, _ = make_backend(socket_path, info)

    with caplog.at_level(logging.DEBUG, logger="bridgewatch.backends.tor"):
        backend.collect()

    messages = "\n".join(record.getMessage() for record in caplog.records)
    # The version looks like an IPv4 address, so it is redacted on purpose:
    # over-redacting debug logs is the safe failure mode.
    assert "GETINFO version=[REDACTED_IP]" in messages
    assert "0.4.9.18" not in messages


def test_check_available_ok(socket_path: Path) -> None:
    backend, controller, _ = make_backend(socket_path)

    assert backend.check_available() is None
    assert controller.close_calls == 1


@pytest.mark.parametrize(
    ("bootstrap", "expected_problem", "expected_detail"),
    [
        pytest.param(
            'NOTICE BOOTSTRAP PROGRESS=50 TAG=requesting_descriptors SUMMARY="Requesting relay descriptors"',
            "bootstrap at 50%",
            "Requesting relay descriptors",
            id="in-progress",
        ),
        pytest.param(
            "NOTICE BOOTSTRAP without the expected fields",
            "bootstrap phase unavailable",
            "NOTICE BOOTSTRAP without the expected fields",
            id="unparsed",
        ),
        pytest.param(None, "bootstrap phase unavailable", None, id="missing"),
    ],
)
def test_not_bootstrapped(
    socket_path: Path,
    bootstrap: str | None,
    expected_problem: str,
    expected_detail: str | None,
) -> None:
    info = dict(GOOD_INFO)
    info["status/bootstrap-phase"] = bootstrap
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert snapshot.problems == (expected_problem,)
    if expected_detail is None:
        assert "bootstrap_phase" not in snapshot.details
    else:
        assert snapshot.details["bootstrap_phase"] == expected_detail


def test_permission_denied_on_stat(locked_socket: Path) -> None:
    controller_calls: list[str] = []

    def factory(path: str) -> FakeController:
        controller_calls.append(path)
        return FakeController(GOOD_INFO)

    backend = TorBackend(
        control_socket=str(locked_socket),
        obfs4_port=TEST_PORT,
        controller_factory=factory,
        port_probe=lambda _port: True,
    )

    with pytest.raises(PermissionError, match="Permission denied"):
        backend.collect()

    assert controller_calls == []
    reason = backend.check_available()
    assert reason is not None
    assert "Permission denied" in reason
    assert "debian-tor" in reason


def test_permission_denied_on_access(readonly_socket: Path) -> None:
    controller_calls: list[str] = []

    def factory(path: str) -> FakeController:
        controller_calls.append(path)
        return FakeController(GOOD_INFO)

    backend = TorBackend(
        control_socket=str(readonly_socket),
        obfs4_port=TEST_PORT,
        controller_factory=factory,
        port_probe=lambda _port: True,
    )

    with pytest.raises(PermissionError, match="Permission denied"):
        backend.collect()

    assert controller_calls == []
    reason = backend.check_available()
    assert reason is not None
    assert f"Permission denied for {readonly_socket}" in reason
    assert "debian-tor" in reason


def test_unreadable_cookie_is_permission_error(socket_path: Path) -> None:
    def factory(_path: str) -> FakeController:
        raise PermissionError("cookie unreadable")

    backend = TorBackend(
        control_socket=str(socket_path),
        obfs4_port=TEST_PORT,
        controller_factory=factory,
        port_probe=lambda _port: True,
    )

    with pytest.raises(PermissionError, match="cookie unreadable"):
        backend.collect()

    reason = backend.check_available()
    assert reason == "cookie unreadable; add your user to the debian-tor group"


def test_missing_socket(tmp_path: Path) -> None:
    missing = tmp_path / "missing.sock"
    controller_calls: list[str] = []

    def factory(path: str) -> FakeController:
        controller_calls.append(path)
        return FakeController(GOOD_INFO)

    backend = TorBackend(
        control_socket=str(missing),
        obfs4_port=TEST_PORT,
        controller_factory=factory,
        port_probe=lambda _port: True,
    )
    expected = f"Tor control socket {missing} does not exist: is tor running?"

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert snapshot.problems == (expected,)
    assert snapshot.uptime_s is None
    assert snapshot.bytes_read is None
    assert snapshot.bytes_written is None
    assert snapshot.clients_24h is None
    assert snapshot.details == {}
    assert controller_calls == []
    assert backend.check_available() == expected


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(
            ConnectionError("cannot connect to Tor control socket /x: boom"),
            id="cannot-connect",
        ),
        pytest.param(
            ConnectionError("Tor authentication failed: boom"),
            id="auth-failed",
        ),
    ],
)
def test_connect_failure_returns_failure_snapshot(
    socket_path: Path, error: ConnectionError
) -> None:
    def factory(_path: str) -> FakeController:
        raise error

    backend = TorBackend(
        control_socket=str(socket_path),
        obfs4_port=TEST_PORT,
        controller_factory=factory,
        port_probe=lambda _port: True,
    )

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert snapshot.problems == (str(error),)
    assert snapshot.uptime_s is None
    assert snapshot.bytes_read is None
    assert snapshot.bytes_written is None
    assert snapshot.clients_24h is None
    assert snapshot.details == {}
    assert backend.check_available() == str(error)


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(SocketError("connection closed"), id="socket-error"),
        pytest.param(ControllerError("unrecognized reply"), id="controller-error"),
    ],
)
def test_get_info_failure_returns_failure_snapshot(
    socket_path: Path, error: Exception
) -> None:
    controller = _FailingController(error)
    backend = TorBackend(
        control_socket=str(socket_path),
        obfs4_port=TEST_PORT,
        controller_factory=lambda _path: controller,
        port_probe=lambda _port: True,
    )

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert len(snapshot.problems) == 1
    assert snapshot.problems[0].startswith("Tor control command failed:")
    assert snapshot.uptime_s is None
    assert snapshot.details == {}
    assert controller.close_calls == 1


def test_obfs4_not_listening(socket_path: Path) -> None:
    backend, _, probed = make_backend(socket_path, probe_ok=False)

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert snapshot.problems == (
        f"nothing is listening on 127.0.0.1:{TEST_PORT} (obfs4)",
    )
    assert probed == [TEST_PORT]


def test_obfs4_port_missing(socket_path: Path) -> None:
    backend, _, probed = make_backend(socket_path, obfs4_port=None)

    snapshot = backend.collect()

    assert snapshot.healthy is False
    assert snapshot.problems == ("obfs4_port not set in config",)
    assert probed == []


@pytest.mark.parametrize(
    ("reachability", "uptime", "failed", "pending"),
    [
        pytest.param("1", "86400", False, False, id="reached"),
        pytest.param("0", "100", False, True, id="pending-within-grace"),
        pytest.param("0", "1799", False, True, id="pending-just-under-grace"),
        pytest.param("0", "1800", True, False, id="failed-at-grace"),
        pytest.param("0", "86400", True, False, id="failed"),
        pytest.param(None, None, True, False, id="unavailable-without-uptime"),
    ],
)
def test_reachability(
    socket_path: Path,
    reachability: str | None,
    uptime: str | None,
    failed: bool,
    pending: bool,
) -> None:
    info = dict(GOOD_INFO)
    info["status/reachability-succeeded/or"] = reachability
    info["uptime"] = uptime
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    if failed:
        assert snapshot.healthy is False
        assert REACHABILITY_PROBLEM in snapshot.problems
        assert "reachability" not in snapshot.details
    elif pending:
        assert snapshot.healthy is True
        assert snapshot.problems == ()
        assert snapshot.details["reachability"] == "pending"
    else:
        assert snapshot.healthy is True
        assert snapshot.problems == ()
        assert "reachability" not in snapshot.details


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param("0", 0, id="zero"),
        pytest.param("86400", 86400, id="number"),
        pytest.param("-1", None, id="negative"),
        pytest.param(None, None, id="none"),
        pytest.param("", None, id="empty"),
        pytest.param("abc", None, id="text"),
        pytest.param("12x", None, id="trailing-text"),
    ],
)
def test_parse_int(raw: str | None, expected: int | None) -> None:
    assert _parse_int(raw) == expected


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        pytest.param('TimeStarted="x" CountrySummary=US=16,DE=8', 24, id="two"),
        pytest.param("CountrySummary=US=8", 8, id="one"),
        pytest.param("CountrySummary=US=16 extra=1", 16, id="trailing-token"),
        pytest.param('TimeStarted="x"', None, id="no-marker"),
        pytest.param("CountrySummary=", None, id="empty-list"),
        pytest.param("CountrySummary=US", None, id="no-count"),
        pytest.param("CountrySummary=US=16,", None, id="trailing-comma"),
        pytest.param("CountrySummary=US=x", None, id="not-a-number"),
        pytest.param(None, None, id="none"),
        pytest.param("", None, id="empty-string"),
    ],
)
def test_parse_clients_seen(summary: str | None, expected: int | None) -> None:
    assert _parse_clients_seen(summary) == expected


def test_parse_clients_seen_rejects_empty_country_code() -> None:
    assert _parse_clients_seen("CountrySummary=us=16,=8") is None


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        pytest.param(
            'TimeStarted="x" CountrySummary=ir=40,de=16,us=16,ch=8,cn=8',
            "IR 40, DE 16, US 16, CH 8, CN 8",
            id="sorted-by-count-then-code",
        ),
        pytest.param(
            "CountrySummary=zz=8,aa=8,mm=16",
            "MM 16, AA 8, ZZ 8",
            id="ties-sort-by-code",
        ),
        pytest.param(
            "CountrySummary=??=8,us=16",
            "US 16, ?? 8",
            id="unknown-country-kept",
        ),
    ],
)
def test_countries_detail(socket_path: Path, summary: str, expected: str) -> None:
    info = dict(GOOD_INFO)
    info["status/clients-seen"] = summary
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.healthy is True
    assert snapshot.details["countries"] == expected


@pytest.mark.parametrize(
    "summary",
    [
        pytest.param("CountrySummary=us=16,=8", id="empty-code"),
        pytest.param("garbage", id="garbage"),
        pytest.param(None, id="missing"),
        pytest.param("CountrySummary=US=x", id="not-a-number"),
    ],
)
def test_malformed_clients_seen_omits_countries(
    socket_path: Path, summary: str | None
) -> None:
    info = dict(GOOD_INFO)
    info["status/clients-seen"] = summary
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.clients_24h is None
    assert "countries" not in snapshot.details


@pytest.mark.parametrize(
    ("fingerprint", "expected"),
    [
        pytest.param(FINGERPRINT_HEX, FINGERPRINT_SHA1, id="fixed-input"),
        pytest.param(FINGERPRINT_HEX.lower(), FINGERPRINT_SHA1, id="lowercase"),
        pytest.param(None, None, id="none"),
        pytest.param("", None, id="empty"),
        pytest.param("ZZ", None, id="not-hex"),
        pytest.param("ABC", None, id="odd-length"),
    ],
)
def test_hash_fingerprint(fingerprint: str | None, expected: str | None) -> None:
    assert _hash_fingerprint(fingerprint) == expected


def test_malformed_metric_values_become_none(socket_path: Path) -> None:
    info = dict(GOOD_INFO)
    info["uptime"] = "not-a-number"
    info["traffic/read"] = ""
    info["traffic/written"] = "12x"
    info["status/clients-seen"] = "garbage"
    info["fingerprint"] = "not-hex"
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.uptime_s is None
    assert snapshot.bytes_read is None
    assert snapshot.bytes_written is None
    assert snapshot.clients_24h is None
    assert "fingerprint_sha1" not in snapshot.details
    assert "note" not in snapshot.details
    assert snapshot.healthy is True


def test_missing_counters_and_optional_info(socket_path: Path) -> None:
    info = dict(GOOD_INFO)
    for key in (
        "version",
        "uptime",
        "traffic/read",
        "traffic/written",
        "status/clients-seen",
        "fingerprint",
    ):
        del info[key]
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.healthy is True
    assert snapshot.problems == ()
    assert snapshot.uptime_s is None
    assert snapshot.bytes_read is None
    assert snapshot.bytes_written is None
    assert snapshot.clients_24h is None
    assert "version" not in snapshot.details
    assert "fingerprint_sha1" not in snapshot.details
    assert "note" not in snapshot.details


def test_regression_clients_seen_unavailable_only(socket_path: Path) -> None:
    # Guards against a batch-GETINFO regression: one unavailable key must
    # not lose the other keys or make the snapshot unhealthy.
    info = dict(GOOD_INFO)
    info["status/clients-seen"] = None
    backend, _, _ = make_backend(socket_path, info)

    snapshot = backend.collect()

    assert snapshot.healthy is True
    assert snapshot.problems == ()
    assert snapshot.clients_24h is None
    assert snapshot.uptime_s == 86400
    assert snapshot.bytes_read == 1024
    assert snapshot.bytes_written == 2048
    assert snapshot.details["version"] == "0.4.8.12"


def test_snapshot_is_frozen(socket_path: Path) -> None:
    snapshot = make_backend(socket_path)[0].collect()

    with pytest.raises(FrozenInstanceError):
        snapshot.healthy = False
