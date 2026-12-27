"""Shared test fakes for backends."""

from collections.abc import Mapping


class FakeController:
    """Fake stem Controller that serves canned info values."""

    def __init__(self, info: Mapping[str, str | None] | None = None) -> None:
        """Store the canned info dict; missing keys return the default."""
        self._info = dict(info or {})
        self.close_calls = 0

    def get_info(self, key: str, default: str | None = None) -> str | None:
        """Return the canned value for key, or default."""
        return self._info.get(key, default)

    def close(self) -> None:
        """Record that the controller was closed."""
        self.close_calls += 1
