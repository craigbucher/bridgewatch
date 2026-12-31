"""Shared backend interface and snapshot type."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol


@dataclass(frozen=True)
class Snapshot:
    """One collected view of a bridge."""

    timestamp: datetime
    backend: str
    healthy: bool
    uptime_s: int | None
    bytes_read: int | None
    bytes_written: int | None
    clients_24h: int | None
    details: Mapping[str, str] = field(default_factory=dict)
    problems: tuple[str, ...] = ()
    row_id: int | None = field(default=None, compare=False)


class Backend(Protocol):
    """A source of monitoring data."""

    name: str

    def collect(self) -> Snapshot:
        """Collect and return one snapshot."""
        ...

    def check_available(self) -> str | None:
        """Return None if the backend can be used, else a short reason."""
        ...

    def applicable(self) -> bool:
        """Return False if this backend does not apply to this machine."""
        ...
