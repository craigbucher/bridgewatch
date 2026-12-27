"""Backend that reads Raspberry Pi power and thermal state with vcgencmd."""

import os
import re
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime

from bridgewatch.backends.base import Snapshot

_THROTTLED_RE = re.compile(r"throttled=(0x[0-9A-Fa-f]+)")
_TIMEOUT_S = 3

_BIT_UNDER_VOLTAGE = 1 << 0
_BIT_FREQ_CAPPED = 1 << 1
_BIT_THROTTLED = 1 << 2
_BIT_SOFT_TEMP_LIMIT = 1 << 3
_BIT_UNDER_VOLTAGE_SINCE_BOOT = 1 << 16
_BIT_FREQ_CAPPED_SINCE_BOOT = 1 << 17
_BIT_THROTTLED_SINCE_BOOT = 1 << 18
_BIT_SOFT_TEMP_LIMIT_SINCE_BOOT = 1 << 19

_PERMISSION_REASON = "permission denied for vcgencmd; add your user to the video group"


def _run_vcgencmd(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run vcgencmd without a shell and capture its output."""
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT_S,
        check=False,
    )


def _read_uptime() -> int | None:
    """Return the uptime in whole seconds from /proc/uptime, or None."""
    try:
        with open("/proc/uptime", encoding="utf-8") as handle:
            first = handle.read().split()[0]
        return int(float(first))
    except (OSError, ValueError, IndexError):
        return None


Runner = Callable[[list[str]], subprocess.CompletedProcess[str]]
UptimeReader = Callable[[], int | None]


class PiBackend:
    """Collect power and thermal state from the local Raspberry Pi firmware."""

    name = "pi"

    def __init__(
        self,
        vcgencmd_path: str = "/usr/bin/vcgencmd",
        runner: Runner = _run_vcgencmd,
        uptime_reader: UptimeReader = _read_uptime,
    ) -> None:
        self.vcgencmd_path = vcgencmd_path
        self._runner = runner
        self._uptime_reader = uptime_reader

    def applicable(self) -> bool:
        """Return True if the vcgencmd path exists on this machine."""
        return os.path.exists(self.vcgencmd_path)

    def check_available(self) -> str | None:
        """Return None if vcgencmd runs, else the reason."""
        try:
            result = self._run()
        except FileNotFoundError:
            return f"vcgencmd not found at {self.vcgencmd_path}"
        except PermissionError:
            return _PERMISSION_REASON
        except subprocess.TimeoutExpired:
            return "vcgencmd timed out"
        except OSError as exc:
            return f"cannot run vcgencmd: {exc}"
        if result.returncode == 0:
            return None
        if self._is_permission_error(result):
            return _PERMISSION_REASON
        return f"vcgencmd failed (exit {result.returncode})"

    def collect(self) -> Snapshot:
        """Return a snapshot; vcgencmd problems go into ``problems``."""
        timestamp = datetime.now(UTC)
        try:
            result = self._run()
        except FileNotFoundError:
            return self._failure(
                timestamp, f"vcgencmd not found at {self.vcgencmd_path}"
            )
        except PermissionError:
            return self._failure(timestamp, _PERMISSION_REASON)
        except subprocess.TimeoutExpired:
            return self._failure(timestamp, "vcgencmd timed out")
        except OSError as exc:
            return self._failure(timestamp, f"cannot run vcgencmd: {exc}")
        if result.returncode != 0:
            if self._is_permission_error(result):
                return self._failure(timestamp, _PERMISSION_REASON)
            return self._failure(
                timestamp, f"vcgencmd failed (exit {result.returncode})"
            )
        match = _THROTTLED_RE.search(result.stdout or "")
        if match is None:
            return self._failure(timestamp, "cannot parse vcgencmd output")
        return self._from_throttled(timestamp, match.group(1))

    def _run(self) -> subprocess.CompletedProcess[str]:
        """Run ``vcgencmd get_throttled`` through the injected runner."""
        return self._runner([self.vcgencmd_path, "get_throttled"])

    @staticmethod
    def _is_permission_error(result: subprocess.CompletedProcess[str]) -> bool:
        output = f"{result.stdout or ''}{result.stderr or ''}"
        return "/dev/vcio" in output or "VCHI" in output

    def _from_throttled(self, timestamp: datetime, raw: str) -> Snapshot:
        flags = int(raw, 16)
        problems: list[str] = []
        notes: list[str] = []

        if flags & _BIT_UNDER_VOLTAGE:
            problems.append("under-voltage now")
        if flags & _BIT_UNDER_VOLTAGE_SINCE_BOOT:
            problems.append(
                "under-voltage occurred since boot; check the power supply; "
                "the flag clears after a reboot"
            )
        if flags & _BIT_THROTTLED:
            problems.append("throttled now")
        if flags & _BIT_SOFT_TEMP_LIMIT:
            problems.append("soft temperature limit now")

        if flags & _BIT_THROTTLED_SINCE_BOOT:
            notes.append("throttling has occurred since boot")
        if flags & _BIT_SOFT_TEMP_LIMIT_SINCE_BOOT:
            notes.append("soft temperature limit has occurred since boot")

        details = {"throttled": raw}
        if notes:
            details["note"] = "; ".join(notes)

        return Snapshot(
            timestamp=timestamp,
            backend=self.name,
            healthy=not problems,
            uptime_s=self._uptime_reader(),
            bytes_read=None,
            bytes_written=None,
            clients_24h=None,
            details=details,
            problems=tuple(problems),
        )

    def _failure(self, timestamp: datetime, problem: str) -> Snapshot:
        return Snapshot(
            timestamp=timestamp,
            backend=self.name,
            healthy=False,
            uptime_s=None,
            bytes_read=None,
            bytes_written=None,
            clients_24h=None,
            problems=(problem,),
        )
