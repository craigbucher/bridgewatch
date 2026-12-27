"""Tests for the Raspberry Pi power and thermal backend."""

import subprocess
from pathlib import Path

import pytest

from bridgewatch.backends.pi import PiBackend

VCGENCMD = "/usr/bin/vcgencmd"
UNDER_VOLTAGE_PROBLEM = (
    "under-voltage occurred since boot; check the power supply; "
    "the flag clears after a reboot"
)


def _completed(
    stdout: str = "",
    *,
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        [VCGENCMD, "get_throttled"],
        returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _backend(
    stdout: str = "throttled=0x0\n",
    *,
    stderr: str = "",
    returncode: int = 0,
    uptime: int | None = 4321,
) -> PiBackend:
    def runner(args: list[str]) -> subprocess.CompletedProcess[str]:
        assert args == [VCGENCMD, "get_throttled"]
        return _completed(stdout, stderr=stderr, returncode=returncode)

    return PiBackend(runner=runner, uptime_reader=lambda: uptime)


def test_healthy_zero_flags() -> None:
    snapshot = _backend("throttled=0x0\n").collect()

    assert snapshot.backend == "pi"
    assert snapshot.healthy is True
    assert snapshot.problems == ()
    assert snapshot.details == {"throttled": "0x0"}
    assert snapshot.uptime_s == 4321
    assert snapshot.bytes_read is None
    assert snapshot.bytes_written is None
    assert snapshot.clients_24h is None


def test_since_boot_flags_make_unhealthy_with_note() -> None:
    snapshot = _backend("throttled=0x50000\n").collect()

    assert snapshot.healthy is False
    assert snapshot.problems == (UNDER_VOLTAGE_PROBLEM,)
    assert snapshot.details == {
        "throttled": "0x50000",
        "note": "throttling has occurred since boot",
    }


def test_zero_x50005_reports_current_and_since_boot_problems() -> None:
    snapshot = _backend("throttled=0x50005\n").collect()

    assert snapshot.healthy is False
    assert snapshot.problems == (
        "under-voltage now",
        UNDER_VOLTAGE_PROBLEM,
        "throttled now",
    )
    assert snapshot.details["throttled"] == "0x50005"
    assert snapshot.details["note"] == "throttling has occurred since boot"


def test_soft_temperature_limit_now_and_since_boot() -> None:
    snapshot = _backend("throttled=0x80008\n").collect()

    assert snapshot.healthy is False
    assert snapshot.problems == ("soft temperature limit now",)
    assert snapshot.details["note"] == (
        "soft temperature limit has occurred since boot"
    )


def test_frequency_capped_flags_are_not_problems() -> None:
    snapshot = _backend("throttled=0x20002\n").collect()

    assert snapshot.healthy is True
    assert snapshot.problems == ()
    assert snapshot.details == {"throttled": "0x20002"}


def test_malformed_output_is_unhealthy() -> None:
    snapshot = _backend("not a throttled line\n").collect()

    assert snapshot.healthy is False
    assert snapshot.problems == ("cannot parse vcgencmd output",)


def test_missing_binary_reports_reason_and_failure_snapshot() -> None:
    def runner(args: list[str]) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(args[0])

    backend = PiBackend(runner=runner, uptime_reader=lambda: 100)

    reason = backend.check_available()
    snapshot = backend.collect()

    assert reason is not None
    assert "not found" in reason
    assert snapshot.healthy is False
    assert snapshot.problems == (reason,)


def test_permission_error_from_runner_mentions_video_group() -> None:
    def runner(args: list[str]) -> subprocess.CompletedProcess[str]:
        raise PermissionError("denied")

    backend = PiBackend(runner=runner, uptime_reader=lambda: 100)

    reason = backend.check_available()

    assert reason is not None
    assert "add your user to the video group" in reason
    assert backend.collect().problems == (reason,)


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        pytest.param(
            "error opening /dev/vcio: Permission denied\n",
            "",
            id="dev-vcio",
        ),
        pytest.param("", "VCHI initialization failed\n", id="vchi"),
    ],
)
def test_nonzero_exit_with_vchio_is_permission_problem(
    stdout: str, stderr: str
) -> None:
    backend = _backend(stdout, stderr=stderr, returncode=1)

    reason = backend.check_available()
    snapshot = backend.collect()

    assert reason is not None
    assert "add your user to the video group" in reason
    assert snapshot.healthy is False
    assert snapshot.problems == (reason,)


def test_other_nonzero_exit_is_failure() -> None:
    backend = _backend("", stderr="bad command\n", returncode=2)

    reason = backend.check_available()

    assert reason == "vcgencmd failed (exit 2)"


def test_check_available_none_when_command_runs() -> None:
    assert _backend().check_available() is None


def test_timeout_is_reported() -> None:
    def runner(args: list[str]) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(args, 3)

    backend = PiBackend(runner=runner, uptime_reader=lambda: 100)

    assert backend.check_available() == "vcgencmd timed out"
    assert backend.collect().problems == ("vcgencmd timed out",)


def test_applicable_checks_path_exists(tmp_path: Path) -> None:
    binary = tmp_path / "vcgencmd"
    binary.write_text("", encoding="utf-8")

    assert PiBackend(vcgencmd_path=str(binary)).applicable() is True
    assert PiBackend(vcgencmd_path=str(tmp_path / "missing")).applicable() is False
