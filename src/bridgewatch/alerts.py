"""Check alert conditions from stored history and send ntfy notifications."""

import logging
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from bridgewatch.backends.base import Snapshot
from bridgewatch.config import AlertConfig
from bridgewatch.redact import redact
from bridgewatch.store import (
    AlertRow,
    ConditionState,
    Store,
    no_traffic_warnings,
)

TITLE = "home server"
REMIND_SECONDS = 24 * 60 * 60
NO_DATA_AFTER = timedelta(hours=2)
NO_DATA_BACKEND = "all"


class AlertSendError(Exception):
    """Sending one notification failed."""


def _no_traffic_states(
    snapshots: Sequence[Snapshot], now: datetime
) -> dict[str, ConditionState]:
    return {
        result.backend: result.state
        for result in no_traffic_warnings(snapshots, now=now)
    }


def _no_data_states(
    snapshots: Sequence[Snapshot], now: datetime
) -> dict[str, ConditionState]:
    if not snapshots:
        return {NO_DATA_BACKEND: ConditionState.UNKNOWN}
    newest = max(snapshot.timestamp for snapshot in snapshots)
    if now - newest >= NO_DATA_AFTER:
        return {NO_DATA_BACKEND: ConditionState.ACTIVE}
    return {NO_DATA_BACKEND: ConditionState.CLEAR}


@dataclass(frozen=True)
class Condition:
    """One alert condition and its per-backend state function."""

    name: str
    evaluate: Callable[[Sequence[Snapshot], datetime], dict[str, ConditionState]]


CONDITIONS: tuple[Condition, ...] = (
    Condition(name="no_traffic", evaluate=_no_traffic_states),
    Condition(name="no_data", evaluate=_no_data_states),
)

LABELS: dict[tuple[str, str], str] = {
    ("no_traffic", "tor"): "no traffic for 24 hours",
    ("no_data", NO_DATA_BACKEND): "no recent checks",
}


def label_for(condition: str, backend: str) -> str | None:
    """Return the neutral label for one condition and backend, if any."""
    return LABELS.get((condition, backend))


def condition_states(
    snapshots: Sequence[Snapshot], now: datetime
) -> dict[tuple[str, str], ConditionState]:
    """Map every (condition, backend) pair to its current state."""
    states: dict[tuple[str, str], ConditionState] = {}
    for condition in CONDITIONS:
        for backend, state in condition.evaluate(snapshots, now).items():
            states[(condition.name, backend)] = state
    return states


class AlertKind(StrEnum):
    """Kind of notification to send."""

    START = "start"
    REMIND = "remind"
    RESOLVED = "resolved"


@dataclass(frozen=True)
class AlertAction:
    """One notification to send and the database change that follows it."""

    kind: AlertKind
    backend: str
    condition: str
    label: str | None


def plan_actions(
    states: Mapping[tuple[str, str], ConditionState],
    rows: Sequence[AlertRow],
    now: datetime,
) -> list[AlertAction]:
    """Choose alert actions from condition states and stored alert rows."""
    row_map = {(row.condition, row.backend): row for row in rows}
    now_epoch = int(now.timestamp())
    actions: list[AlertAction] = []
    for condition, backend in sorted(set(states) | set(row_map)):
        state = states.get((condition, backend), ConditionState.UNKNOWN)
        row = row_map.get((condition, backend))
        kind: AlertKind | None = None
        if state is ConditionState.ACTIVE:
            if row is None:
                kind = AlertKind.START
            elif now_epoch - row.last_sent >= REMIND_SECONDS:
                kind = AlertKind.REMIND
        elif state is ConditionState.CLEAR and row is not None:
            kind = AlertKind.RESOLVED
        if kind is not None:
            actions.append(
                AlertAction(
                    kind=kind,
                    backend=backend,
                    condition=condition,
                    label=label_for(condition, backend),
                )
            )
    return actions


def format_message(label: str, kind: AlertKind) -> str:
    """Return the notification body for one alert action."""
    if kind is AlertKind.RESOLVED:
        return f"{TITLE}: {label} resolved"
    return f"{TITLE}: {label}"


class AlertSender(Protocol):
    """Sends one notification."""

    def send(self, title: str, message: str) -> None:
        """Send a notification, or raise AlertSendError."""
        ...


class NtfySender:
    """Send notifications through an ntfy server."""

    def __init__(self, config: AlertConfig, *, timeout: float = 10.0) -> None:
        self._config = config
        self._timeout = timeout

    def send(self, title: str, message: str) -> None:
        url = f"{self._config.ntfy_url.rstrip('/')}/{self._config.topic}"
        headers = {"Title": title}
        if self._config.token is not None:
            headers["Authorization"] = f"Bearer {self._config.token}"
        request = urllib.request.Request(
            url,
            data=message.encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout):
                return
        except urllib.error.HTTPError as exc:
            raise AlertSendError(f"send failed: HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            reason = exc.reason
            name = (
                type(reason).__name__
                if isinstance(reason, BaseException)
                else type(exc).__name__
            )
            raise AlertSendError(f"send failed: {name}") from None
        except Exception as exc:  # noqa: BLE001 - never expose URL or request details
            raise AlertSendError(f"send failed: {type(exc).__name__}") from None


def scrub(text: str, secrets: Iterable[str]) -> str:
    """Hide secret values in text, then apply the shared redactor."""
    result = text
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[REDACTED]")
    return redact(result)


def run_alerts(
    store: Store,
    config: AlertConfig,
    sender: AlertSender,
    now: datetime,
) -> list[str]:
    """Check conditions, send notifications, and update alert rows.

    Send first, then write the row. Return error lines; an empty list
    means success.
    """
    logger = logging.getLogger("bridgewatch")
    secrets = tuple(
        secret for secret in (config.topic, config.token) if secret is not None
    )
    snapshots = store.snapshots_since(now - timedelta(hours=24))
    states = condition_states(snapshots, now)
    rows = store.list_alerts()
    actions = plan_actions(states, rows, now)
    rows_by_key = {(row.condition, row.backend): row for row in rows}
    now_epoch = int(now.timestamp())
    errors: list[str] = []
    for action in actions:
        if action.label is None:
            detail = (
                f"missing label for condition {action.condition} "
                f"on backend {action.backend}"
            )
            logger.debug("alert skipped: %s", scrub(detail, secrets))
            errors.append(f"Error: {scrub(detail, secrets)}")
            continue
        body = scrub(format_message(action.label, action.kind), secrets)
        try:
            sender.send(TITLE, body)
        except AlertSendError as exc:
            detail = scrub(str(exc), secrets)
            logger.debug("alert send failed: %s", detail)
            errors.append(f"Error: {detail}")
            continue
        if action.kind is AlertKind.START:
            store.upsert_alert(
                AlertRow(
                    backend=action.backend,
                    condition=action.condition,
                    first_seen=now_epoch,
                    last_sent=now_epoch,
                )
            )
        elif action.kind is AlertKind.REMIND:
            existing = rows_by_key.get((action.condition, action.backend))
            first_seen = existing.first_seen if existing is not None else now_epoch
            store.upsert_alert(
                AlertRow(
                    backend=action.backend,
                    condition=action.condition,
                    first_seen=first_seen,
                    last_sent=now_epoch,
                )
            )
        else:
            store.delete_alert(action.backend, action.condition)
    return errors
