"""Tests for config loading."""

from pathlib import Path

import pytest

from bridgewatch.config import (
    DEFAULT_TOR_CONTROL_SOCKET,
    Config,
    ConfigError,
    load_config,
)


def _write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_file_uses_defaults(tmp_path: Path) -> None:
    config = load_config(tmp_path / "missing.toml")

    assert config == Config()
    assert config.tor_control_socket == DEFAULT_TOR_CONTROL_SOCKET
    assert config.obfs4_port is None


@pytest.mark.parametrize("port", [1, 65535])
def test_valid_obfs4_port_accepted(tmp_path: Path, port: int) -> None:
    path = _write_config(tmp_path, f"[tor]\nobfs4_port = {port}\n")

    assert load_config(path).obfs4_port == port


@pytest.mark.parametrize("port", [0, 65536])
def test_invalid_obfs4_port_rejected(tmp_path: Path, port: int) -> None:
    path = _write_config(tmp_path, f"[tor]\nobfs4_port = {port}\n")

    with pytest.raises(ConfigError):
        load_config(path)


@pytest.mark.parametrize("raw", ["true", "false"])
def test_bool_obfs4_port_rejected(tmp_path: Path, raw: str) -> None:
    path = _write_config(tmp_path, f"[tor]\nobfs4_port = {raw}\n")

    with pytest.raises(ConfigError):
        load_config(path)


def test_malformed_toml_raises_config_error(tmp_path: Path) -> None:
    path = _write_config(tmp_path, "[tor\ncontrol_socket = ")

    with pytest.raises(ConfigError):
        load_config(path)
