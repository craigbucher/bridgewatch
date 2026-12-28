"""Shared test fakes for backends and alert sending."""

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


class FakeSender:
    """Fake alert sender that records messages and can raise an error."""

    def __init__(self, error: Exception | None = None) -> None:
        self.sent: list[tuple[str, str]] = []
        self.error = error

    def send(self, title: str, message: str) -> None:
        """Record one message, or raise the configured error."""
        if self.error is not None:
            raise self.error
        self.sent.append((title, message))
