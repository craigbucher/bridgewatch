"""Tests for snapshot output formatting."""

import io
import json
from datetime import UTC, datetime

import pytest
from rich.console import Console

from bridgewatch.backends.base import Snapshot
from bridgewatch.output import (
    exit_code_for,
    format_bytes,
    format_json,
    format_table,
    format_uptime,
)

TIMESTAMP = datetime(2026, 12, 21, 12, 34, 56, tzinfo=UTC)


def _snapshot(
    *,
    healthy: bool = True,
    problems: tuple[str, ...] = (),
    uptime_s: int | None = 273600,
    bytes_read: int | None = 1288490189,
    bytes_written: int | None = 2048,
    clients_24h: int | None = 24,
    details: dict[str, str] | None = None,
) -> Snapshot:
    return Snapshot(
        timestamp=TIMESTAMP,
        backend="tor",
        healthy=healthy,
        uptime_s=uptime_s,
        bytes_read=bytes_read,
        bytes_written=bytes_written,
        clients_24h=clients_24h,
        details={"version": "0.4.8.12"} if details is None else details,
        problems=problems,
    )


def _render_table(snapshot: Snapshot, **console_kwargs: object) -> str:
    stream = io.StringIO()
    console = Console(file=stream, width=200, **console_kwargs)
    console.print(format_table([snapshot]))
    return stream.getvalue()


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        pytest.param(None, "n/a", id="none"),
        pytest.param(-1, "n/a", id="negative"),
        pytest.param(0, "0s", id="zero"),
        pytest.param(59, "59s", id="seconds"),
        pytest.param(60, "1m 0s", id="minute"),
        pytest.param(3660, "1h 1m", id="hour"),
        pytest.param(273600, "3d 4h", id="days"),
    ],
)
def test_format_uptime(seconds: int | None, expected: str) -> None:
    assert format_uptime(seconds) == expected


@pytest.mark.parametrize(
    ("count", "expected"),
    [
        pytest.param(None, "n/a", id="none"),
        pytest.param(-1, "n/a", id="negative"),
        pytest.param(0, "0 B", id="zero"),
        pytest.param(1023, "1023 B", id="bytes"),
        pytest.param(1024, "1.0 KiB", id="kib"),
        pytest.param(1536, "1.5 KiB", id="fractional-kib"),
        pytest.param(1288490189, "1.2 GiB", id="gib"),
        pytest.param(1024**4, "1.0 TiB", id="tib"),
    ],
)
def test_format_bytes(count: int | None, expected: str) -> None:
    assert format_bytes(count) == expected


def test_format_json_uses_raw_values_and_iso_utc() -> None:
    snapshot = _snapshot(
        healthy=False,
        problems=("bootstrap at 50%",),
        details={"bootstrap_phase": "Requesting relay descriptors"},
    )

    data = json.loads(format_json([snapshot]))

    assert data == {
        "snapshots": [
            {
                "timestamp": "2026-12-21T12:34:56Z",
                "backend": "tor",
                "healthy": False,
                "uptime_s": 273600,
                "bytes_read": 1288490189,
                "bytes_written": 2048,
                "clients_24h": 24,
                "details": {"bootstrap_phase": "Requesting relay descriptors"},
                "problems": ["bootstrap at 50%"],
            }
        ]
    }
    values = data["snapshots"][0]
    assert isinstance(values["uptime_s"], int)
    assert isinstance(values["bytes_read"], int)
    assert isinstance(values["bytes_written"], int)
    assert isinstance(values["clients_24h"], int)


def test_format_json_empty_snapshot_list() -> None:
    assert json.loads(format_json([])) == {"snapshots": []}


def test_healthy_table_is_vertical_with_green_title_and_human_values() -> None:
    snapshot = _snapshot(details={"version": "0.4.8.12", "custom_key": "custom value"})

    output = _render_table(snapshot, force_terminal=True, color_system="standard")

    assert "tor  ✔ healthy" in output
    assert "Field" in output
    assert "Value" in output
    assert "2026-12-21T12:34:56Z" in output
    assert "Uptime" in output
    assert "3d 4h" in output
    assert "Read / written" in output
    assert "1.2 GiB / 2.0 KiB" in output
    assert "Clients (24 h)" in output
    assert "Tor version" in output
    assert "custom_key" in output
    assert "32m" in output
    assert "31m" not in output


def test_table_omits_missing_rows_but_keeps_uptime() -> None:
    snapshot = _snapshot(
        uptime_s=None,
        bytes_read=None,
        bytes_written=None,
        clients_24h=None,
        details={},
    )

    output = _render_table(snapshot)

    assert "Uptime" in output
    assert "Read / written" not in output
    assert "Clients (24 h)" not in output


def test_table_keeps_read_row_when_only_one_counter_is_present() -> None:
    snapshot = _snapshot(bytes_read=None, bytes_written=2048, clients_24h=0)

    output = _render_table(snapshot)

    assert "Read / written" in output
    assert "n/a / 2.0 KiB" in output
    assert "Clients (24 h)" in output


def test_details_use_readable_labels() -> None:
    snapshot = _snapshot(
        details={
            "version": "v1",
            "fingerprint_sha1": "abcd",
            "bootstrap_phase": "Done",
            "note": "hello",
            "reachability": "yes",
        }
    )

    output = _render_table(snapshot)

    for label in (
        "Tor version",
        "Fingerprint hash",
        "Bootstrap",
        "Note",
        "Reachability",
    ):
        assert label in output


def test_countries_row_and_rounding_note() -> None:
    snapshot = _snapshot(details={"version": "0.4.8.12", "countries": "IR 40, US 16"})

    output = _render_table(snapshot, force_terminal=True, color_system="standard")

    assert "Countries (24 h)" in output
    assert "IR 40, US 16" in output
    assert "Tor rounds each country count up to a multiple of 8." in output
    assert "2m" in output


def test_rounding_note_omitted_without_countries() -> None:
    output = _render_table(_snapshot())

    assert "Countries (24 h)" not in output
    assert "multiple of 8" not in output


def test_healthy_table_has_no_problems_section() -> None:
    output = _render_table(_snapshot())

    assert "✘" not in output


def test_unhealthy_table_has_red_title_and_red_problems() -> None:
    snapshot = _snapshot(
        healthy=False, problems=("bootstrap at 50%", "no clients"), details={}
    )

    output = _render_table(snapshot, force_terminal=True, color_system="standard")

    assert "tor  ✘ unhealthy" in output
    assert "✘ bootstrap at 50%" in output
    assert "✘ no clients" in output
    assert "31m" in output


def test_unhealthy_table_problems_are_one_per_line() -> None:
    snapshot = _snapshot(healthy=False, problems=("first", "second"), details={})

    lines = [line.strip() for line in _render_table(snapshot).splitlines()]

    assert "✘ first" in lines
    assert "✘ second" in lines


def test_one_table_per_snapshot() -> None:
    stream = io.StringIO()
    console = Console(file=stream, width=200)
    first = _snapshot()
    second = Snapshot(
        timestamp=TIMESTAMP,
        backend="other",
        healthy=True,
        uptime_s=None,
        bytes_read=None,
        bytes_written=None,
        clients_24h=None,
        details={},
        problems=(),
    )
    console.print(format_table([first, second]))

    output = stream.getvalue()
    assert "tor  ✔ healthy" in output
    assert "other  ✔ healthy" in output
    assert output.count("Uptime") == 2


def test_table_colors_off_when_output_is_not_a_terminal() -> None:
    stream = io.StringIO()
    console = Console(file=stream, width=200)
    console.print(format_table([_snapshot(healthy=False, problems=("down",))]))

    assert "\x1b[" not in stream.getvalue()


def test_exit_code_for() -> None:
    assert exit_code_for([_snapshot()]) == 0
    assert exit_code_for([_snapshot(healthy=False)]) == 1
    assert exit_code_for([_snapshot(), _snapshot(healthy=False)]) == 1
