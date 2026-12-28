"""Load machine-local settings from ~/.config/bridgewatch/config.toml."""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_TOR_CONTROL_SOCKET = "/run/tor/control"
_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ConfigError(Exception):
    """The config file is malformed or has an invalid value."""


@dataclass(frozen=True)
class AlertConfig:
    """Settings for sending alerts through ntfy."""

    ntfy_url: str
    topic: str
    token: str | None = None


@dataclass(frozen=True)
class Config:
    """Settings read from the user config file."""

    tor_control_socket: str = DEFAULT_TOR_CONTROL_SOCKET
    obfs4_port: int | None = None
    alert: AlertConfig | None = None


def _load_alert(data: dict[str, object]) -> AlertConfig | None:
    alert = data.get("alert")
    if alert is None:
        return None
    if not isinstance(alert, dict):
        raise ConfigError("[alert] must be a table")
    if not alert:
        return None

    ntfy_url = alert.get("ntfy_url")
    if not isinstance(ntfy_url, str) or not ntfy_url:
        raise ConfigError("alert.ntfy_url must be an http(s) URL")
    parsed = urlsplit(ntfy_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("alert.ntfy_url must be an http(s) URL with a host")

    topic = alert.get("topic")
    if not isinstance(topic, str) or not _TOPIC_RE.fullmatch(topic):
        raise ConfigError("alert.topic must match ^[A-Za-z0-9_-]{1,64}$")

    token = alert.get("token")
    if token is not None and (not isinstance(token, str) or not token):
        raise ConfigError("alert.token must be a non-empty string")

    return AlertConfig(
        ntfy_url=ntfy_url.rstrip("/"),
        topic=topic,
        token=token,
    )


def load_config(path: Path | None = None) -> Config:
    """Load config; a missing file uses the defaults.

    Raise ConfigError for malformed TOML or an invalid value.
    """
    config_path = (
        path
        if path is not None
        else Path("~/.config/bridgewatch/config.toml").expanduser()
    )
    if not config_path.exists():
        return Config()
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from exc
    tor = data.get("tor", {})
    if not isinstance(tor, dict):
        raise ConfigError("[tor] must be a table")

    control_socket = tor.get("control_socket", DEFAULT_TOR_CONTROL_SOCKET)
    if not isinstance(control_socket, str) or not control_socket:
        raise ConfigError("tor.control_socket must be a non-empty string")

    obfs4_port = tor.get("obfs4_port")
    if obfs4_port is not None and (
        isinstance(obfs4_port, bool)
        or not isinstance(obfs4_port, int)
        or not 1 <= obfs4_port <= 65535
    ):
        raise ConfigError("tor.obfs4_port must be an int from 1 to 65535")

    return Config(
        tor_control_socket=control_socket,
        obfs4_port=obfs4_port,
        alert=_load_alert(data),
    )
