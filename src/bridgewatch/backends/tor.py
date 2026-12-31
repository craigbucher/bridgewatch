"""Backend that reads bridge state from the local Tor control socket."""

import hashlib
import logging
import os
import re
import socket
from collections.abc import Callable
from datetime import UTC, datetime

from stem import ControllerError, SocketError
from stem.connection import AuthenticationFailure, UnreadableCookieFile
from stem.control import Controller

from bridgewatch.backends.base import Snapshot
from bridgewatch.redact import redact

logger = logging.getLogger(__name__)

_INFO_KEYS = [
    "version",
    "uptime",
    "traffic/read",
    "traffic/written",
    "status/bootstrap-phase",
    "status/clients-seen",
    "status/reachability-succeeded/or",
    "fingerprint",
]

_BOOTSTRAP_RE = re.compile(r"PROGRESS=(\d+)\s+TAG=\S+\s+SUMMARY=\"([^\"]*)\"")
_REACHABILITY_GRACE_S = 1800
_WARMING_UP_S = 3 * 60 * 60
_LISTEN_TIMEOUT_S = 2


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        parsed = int(value)
    except ValueError:
        return None
    if parsed < 0:
        return None
    return parsed


def _parse_countries(summary: str | None) -> list[tuple[str, int]] | None:
    """Return (country code, count) pairs from a clients-seen summary."""
    if not summary:
        return None
    marker = "CountrySummary="
    index = summary.find(marker)
    if index == -1:
        return None
    raw = summary[index + len(marker) :].split(" ", 1)[0]
    if not raw:
        return None
    countries: list[tuple[str, int]] = []
    for part in raw.split(","):
        code, sep, count = part.partition("=")
        if not sep or not code:
            return None
        try:
            value = int(count)
        except ValueError:
            return None
        countries.append((code.upper(), value))
    return countries


def _format_countries(countries: list[tuple[str, int]]) -> str:
    """Format country counts as ``IR 40, DE 16``, sorted by count then code."""
    ordered = sorted(countries, key=lambda item: (-item[1], item[0]))
    return ", ".join(f"{code} {count}" for code, count in ordered)


def _parse_clients_seen(summary: str | None) -> int | None:
    # Tor rounds each country count up to a multiple of 8, so the sum is approximate.
    countries = _parse_countries(summary)
    if countries is None:
        return None
    return sum(count for _, count in countries)


def _hash_fingerprint(fingerprint: str | None) -> str | None:
    if not fingerprint:
        return None
    try:
        raw = bytes.fromhex(fingerprint)
    except ValueError:
        return None
    return hashlib.sha1(raw).hexdigest().upper()


def _probe_port(port: int) -> bool:
    """Return True if something accepts a TCP connection on 127.0.0.1:port."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=_LISTEN_TIMEOUT_S):
            return True
    except OSError:
        return False


def _connect_controller(control_socket: str) -> Controller:
    """Connect to the control socket and authenticate."""
    try:
        controller = Controller.from_socket_file(control_socket)
    except SocketError as exc:
        raise ConnectionError(
            f"cannot connect to Tor control socket {control_socket}: {exc}"
        ) from exc
    try:
        controller.authenticate()
    except UnreadableCookieFile as exc:
        controller.close()
        raise PermissionError(str(exc)) from exc
    except AuthenticationFailure as exc:
        controller.close()
        raise ConnectionError(f"Tor authentication failed: {exc}") from exc
    except (SocketError, ControllerError) as exc:
        controller.close()
        raise ConnectionError(f"Tor control command failed: {exc}") from exc
    return controller


ControllerFactory = Callable[[str], Controller]
PortProbe = Callable[[int], bool]


class TorBackend:
    """Collect status from a running Tor process over its control socket."""

    name = "tor"

    def __init__(
        self,
        control_socket: str = "/run/tor/control",
        obfs4_port: int | None = None,
        controller_factory: ControllerFactory = _connect_controller,
        port_probe: PortProbe = _probe_port,
    ) -> None:
        self.control_socket = control_socket
        self.obfs4_port = obfs4_port
        self._controller_factory = controller_factory
        self._port_probe = port_probe

    def applicable(self) -> bool:
        """Return True; Tor is relevant on every machine."""
        return True

    def check_available(self) -> str | None:
        """Return None if the control socket is usable, else the reason."""
        try:
            problem = self._socket_problem()
        except PermissionError as exc:
            return f"{exc}; add your user to the debian-tor group"
        if problem:
            return problem
        try:
            controller = self._connect()
        except PermissionError as exc:
            return f"{exc}; add your user to the debian-tor group"
        except ConnectionError as exc:
            return str(exc)
        controller.close()
        return None

    def collect(self) -> Snapshot:
        """Return a snapshot; connection problems go into ``problems``."""
        timestamp = datetime.now(UTC)
        problem = self._socket_problem()
        if problem:
            return self._failure(timestamp, problem)
        try:
            controller = self._connect()
        except ConnectionError as exc:
            return self._failure(timestamp, str(exc))
        try:
            info: dict[str, str | None] = {}
            for key in _INFO_KEYS:
                value = controller.get_info(key, None)
                info[key] = value
                if logger.isEnabledFor(logging.DEBUG):
                    logger.debug(
                        "GETINFO %s=%s",
                        key,
                        None if value is None else redact(value),
                    )
        except (SocketError, ControllerError) as exc:
            return self._failure(timestamp, f"Tor control command failed: {exc}")
        finally:
            controller.close()
        return self._from_info(timestamp, info)

    def _socket_problem(self) -> str | None:
        """Return the reason when the socket is missing; raise PermissionError."""
        try:
            os.stat(self.control_socket)
        except FileNotFoundError:
            return (
                f"Tor control socket {self.control_socket} does not exist: "
                "is tor running?"
            )
        except PermissionError as exc:
            raise PermissionError(
                f"Permission denied for {self.control_socket}"
            ) from exc
        if not os.access(self.control_socket, os.R_OK | os.W_OK):
            raise PermissionError(f"Permission denied for {self.control_socket}")
        return None

    def _connect(self) -> Controller:
        """Open an authenticated controller through the injected factory."""
        return self._controller_factory(self.control_socket)

    def _from_info(self, timestamp: datetime, info: dict[str, str | None]) -> Snapshot:
        problems: list[str] = []
        details: dict[str, str] = {}

        version = info.get("version")
        if version:
            details["version"] = version

        bootstrap = info.get("status/bootstrap-phase")
        progress: int | None = None
        if bootstrap:
            match = _BOOTSTRAP_RE.search(bootstrap)
            if match:
                progress = int(match.group(1))
                details["bootstrap_phase"] = match.group(2)
            else:
                details["bootstrap_phase"] = bootstrap
        if progress is None:
            problems.append("bootstrap phase unavailable")
        elif progress != 100:
            problems.append(f"bootstrap at {progress}%")

        uptime_s = _parse_int(info.get("uptime"))
        if uptime_s is not None and uptime_s < _WARMING_UP_S:
            details["note"] = "warming up"
        if info.get("status/reachability-succeeded/or") != "1":
            if uptime_s is not None and uptime_s < _REACHABILITY_GRACE_S:
                details["reachability"] = "pending"
            else:
                problems.append(
                    "ORPort reachability test failed: "
                    "check the router forwards the ORPort"
                )

        if self.obfs4_port is None:
            problems.append("obfs4_port not set in config")
        elif not self._port_probe(self.obfs4_port):
            problems.append(
                f"nothing is listening on 127.0.0.1:{self.obfs4_port} (obfs4)"
            )

        fingerprint_sha1 = _hash_fingerprint(info.get("fingerprint"))
        if fingerprint_sha1:
            details["fingerprint_sha1"] = fingerprint_sha1

        countries = _parse_countries(info.get("status/clients-seen"))
        clients_24h: int | None = None
        if countries is not None:
            clients_24h = sum(count for _, count in countries)
            details["countries"] = _format_countries(countries)

        return Snapshot(
            timestamp=timestamp,
            backend=self.name,
            healthy=not problems,
            uptime_s=uptime_s,
            bytes_read=_parse_int(info.get("traffic/read")),
            bytes_written=_parse_int(info.get("traffic/written")),
            clients_24h=clients_24h,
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
