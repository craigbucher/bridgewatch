"""Check alert conditions from stored history and send ntfy notifications."""

import logging
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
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
    uptime_restarted,
)

TITLE = "home server"
REMIND_SECONDS = 24 * 60 * 60
NO_DATA_AFTER = timedelta(hours=2)
NO_DATA_BACKEND = "all"
REBOOT_MATCH_WINDOW_S = 30 * 60
RESTART_CONDITION = "restarted"
RESTART_BACKENDS = ("pi", "tor")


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
class AlertEvent:
    """One restart or other event found in the stored readings."""

    condition: str
    backend: str
    event_id: int
    occurred_at: int
    notify: bool = True


@dataclass(frozen=True)
class StateCondition:
    """One condition with a state per backend."""

    name: str
    evaluate: Callable[[Sequence[Snapshot], datetime], dict[str, ConditionState]]


@dataclass(frozen=True)
class EventCondition:
    """One condition that reports events, such as a restart."""

    name: str
    detect: Callable[[Sequence[Snapshot], datetime], list[AlertEvent]]


Condition = StateCondition | EventCondition


def _ordered(snapshots: Sequence[Snapshot]) -> list[Snapshot]:
    """Return readings in observation order.

    Stored readings have a row id that records insertion order, even when
    the clock moves backward after a boot. Without row ids, keep the given
    order.
    """
    if all(snapshot.row_id is not None for snapshot in snapshots):
        return sorted(
            snapshots,
            key=lambda snapshot: snapshot.row_id if snapshot.row_id is not None else 0,
        )
    return list(snapshots)


def _restart_events(snapshots: Sequence[Snapshot], now: datetime) -> list[AlertEvent]:
    """Return one event for each uptime drop on pi or tor."""
    del now  # The lookback window is already applied by the store query.
    grouped: dict[str, list[Snapshot]] = {}
    for snapshot in snapshots:
        grouped.setdefault(snapshot.backend, []).append(snapshot)

    raw_events: list[tuple[AlertEvent, Snapshot]] = []
    for backend in sorted(grouped):
        if backend not in RESTART_BACKENDS:
            continue
        previous: int | None = None
        readings = _ordered(grouped[backend])
        for index, snapshot in enumerate(readings):
            uptime = snapshot.uptime_s
            if uptime is None:
                continue
            if uptime_restarted(uptime, previous):
                event_id = snapshot.row_id if snapshot.row_id is not None else index
                event = AlertEvent(
                    condition=RESTART_CONDITION,
                    backend=backend,
                    event_id=event_id,
                    occurred_at=int(snapshot.timestamp.timestamp()),
                )
                raw_events.append((event, snapshot))
            previous = uptime

    pi_readings = [
        snapshot
        for snapshot in _ordered(grouped.get("pi", ()))
        if snapshot.uptime_s is not None and snapshot.row_id is not None
    ]
    events: list[AlertEvent] = []
    for event, snapshot in raw_events:
        if (
            event.backend == "tor"
            and snapshot.uptime_s is not None
            and snapshot.row_id is not None
            and pi_readings
        ):
            tor_row = snapshot.row_id
            tor_time = snapshot.timestamp
            # Pick the Pi reading nearest in row id. Ties happen when the
            # Pi row sits on either side of the Tor row. Readings from one
            # record run are seconds apart on one clock, so break ties by
            # the closest timestamp to select the reading from the same run.
            nearest = min(
                pi_readings,
                key=lambda item: (
                    abs((item.row_id or 0) - tor_row),
                    abs((item.timestamp - tor_time).total_seconds()),
                ),
            )
            difference = (nearest.uptime_s or 0) - snapshot.uptime_s
            if 0 <= difference < REBOOT_MATCH_WINDOW_S:
                event = replace(event, notify=False)
        events.append(event)
    return events


STATE_CONDITIONS: tuple[StateCondition, ...] = (
    StateCondition(name="no_traffic", evaluate=_no_traffic_states),
    StateCondition(name="no_data", evaluate=_no_data_states),
)
EVENT_CONDITIONS: tuple[EventCondition, ...] = (
    EventCondition(name=RESTART_CONDITION, detect=_restart_events),
)
CONDITIONS: tuple[Condition, ...] = STATE_CONDITIONS + EVENT_CONDITIONS
STATE_CONDITION_NAMES = frozenset(condition.name for condition in STATE_CONDITIONS)
EVENT_CONDITION_NAMES = frozenset(condition.name for condition in EVENT_CONDITIONS)

LABELS: dict[tuple[str, str], str] = {
    ("no_traffic", "tor"): "no traffic for 24 hours",
    ("no_data", NO_DATA_BACKEND): "no recent checks",
    (RESTART_CONDITION, "pi"): "server rebooted",
    (RESTART_CONDITION, "tor"): "service restarted",
}


def label_for(condition: str, backend: str) -> str | None:
    """Return the neutral label for one condition and backend, if any."""
    return LABELS.get((condition, backend))


def condition_states(
    snapshots: Sequence[Snapshot], now: datetime
) -> dict[tuple[str, str], ConditionState]:
    """Map every (condition, backend) pair to its current state."""
    states: dict[tuple[str, str], ConditionState] = {}
    for condition in STATE_CONDITIONS:
        for backend, state in condition.evaluate(snapshots, now).items():
            states[(condition.name, backend)] = state
    return states


def condition_events(snapshots: Sequence[Snapshot], now: datetime) -> list[AlertEvent]:
    """Return all events reported by event conditions."""
    events: list[AlertEvent] = []
    for condition in EVENT_CONDITIONS:
        events.extend(condition.detect(snapshots, now))
    return events


class AlertKind(StrEnum):
    """Kind of notification to send."""

    START = "start"
    REMIND = "remind"
    RESOLVED = "resolved"
    EVENT = "event"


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
    row_map = {
        (row.condition, row.backend): row
        for row in rows
        if row.condition in STATE_CONDITION_NAMES
    }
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


@dataclass(frozen=True)
class EventAction:
    """One event to notify or record, and the row change that follows."""

    condition: str
    backend: str
    event_id: int
    occurred_at: int
    label: str | None
    notify: bool


def plan_event_actions(
    events: Sequence[AlertEvent],
    rows: Sequence[AlertRow],
) -> list[EventAction]:
    """Choose pending event actions from events and stored alert rows."""
    row_map = {
        (row.condition, row.backend): row
        for row in rows
        if row.condition in EVENT_CONDITION_NAMES
    }
    actions: list[EventAction] = []
    ordered = sorted(
        events, key=lambda event: (event.condition, event.backend, event.event_id)
    )
    for event in ordered:
        row = row_map.get((event.condition, event.backend))
        if row is not None and event.event_id <= row.last_sent:
            continue
        actions.append(
            EventAction(
                condition=event.condition,
                backend=event.backend,
                event_id=event.event_id,
                occurred_at=event.occurred_at,
                label=label_for(event.condition, event.backend),
                notify=event.notify,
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
    events = condition_events(snapshots, now)
    rows = store.list_alerts()
    actions = plan_actions(states, rows, now)
    event_actions = plan_event_actions(events, rows)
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

    failed_event_keys: set[tuple[str, str]] = set()
    for event in event_actions:
        key = (event.condition, event.backend)
        if key in failed_event_keys:
            continue
        if event.label is None:
            detail = (
                f"missing label for condition {event.condition} "
                f"on backend {event.backend}"
            )
            logger.debug("alert skipped: %s", scrub(detail, secrets))
            errors.append(f"Error: {scrub(detail, secrets)}")
            continue
        marker = AlertRow(
            backend=event.backend,
            condition=event.condition,
            first_seen=event.occurred_at,
            last_sent=event.event_id,
        )
        if not event.notify:
            store.upsert_alert(marker)
            continue
        body = scrub(format_message(event.label, AlertKind.EVENT), secrets)
        try:
            sender.send(TITLE, body)
        except AlertSendError as exc:
            detail = scrub(str(exc), secrets)
            logger.debug("alert send failed: %s", detail)
            errors.append(f"Error: {detail}")
            failed_event_keys.add(key)
            continue
        store.upsert_alert(marker)
    return errors
