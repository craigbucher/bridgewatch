"""Load machine-local settings from ~/.config/bridgewatch/config.toml."""

import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TOR_CONTROL_SOCKET = "/run/tor/control"


class ConfigError(Exception):
    """The config file is malformed or has an invalid value."""


@dataclass(frozen=True)
class Config:
    """Settings read from the user config file."""

    tor_control_socket: str = DEFAULT_TOR_CONTROL_SOCKET
    obfs4_port: int | None = None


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

    return Config(tor_control_socket=control_socket, obfs4_port=obfs4_port)
