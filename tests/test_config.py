"""Tests for config loading."""

from pathlib import Path

import pytest

from bridgewatch.config import (
    DEFAULT_TOR_CONTROL_SOCKET,
    AlertConfig,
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


def test_missing_alert_section_disables_alerts(tmp_path: Path) -> None:
    path = _write_config(tmp_path, "[tor]\nobfs4_port = 12345\n")

    assert load_config(path).alert is None


def test_empty_alert_section_disables_alerts(tmp_path: Path) -> None:
    path = _write_config(tmp_path, "[alert]\n")

    assert load_config(path).alert is None


def test_alert_config_parsed_and_trailing_slash_removed(tmp_path: Path) -> None:
    path = _write_config(
        tmp_path,
        '[alert]\nntfy_url = "https://ntfy.sh/"\n'
        'topic = "abc_DEF-123"\ntoken = "tok"\n',
    )

    assert load_config(path).alert == AlertConfig(
        ntfy_url="https://ntfy.sh",
        topic="abc_DEF-123",
        token="tok",
    )


def test_alert_config_token_is_optional(tmp_path: Path) -> None:
    path = _write_config(
        tmp_path,
        '[alert]\nntfy_url = "http://ntfy.example"\ntopic = "topic"\n',
    )

    alert = load_config(path).alert
    assert alert is not None
    assert alert.token is None


@pytest.mark.parametrize("topic", ["a", "A0_-", "x" * 64])
def test_valid_alert_topic_accepted(tmp_path: Path, topic: str) -> None:
    path = _write_config(
        tmp_path,
        f'[alert]\nntfy_url = "https://ntfy.sh"\ntopic = "{topic}"\n',
    )

    alert = load_config(path).alert
    assert alert is not None
    assert alert.topic == topic


@pytest.mark.parametrize(
    "topic",
    ["", "a b", "a/b", "a?b", "a#b", "a.b", "x" * 65],
)
def test_invalid_alert_topic_rejected_without_echoing_value(
    tmp_path: Path, topic: str
) -> None:
    path = _write_config(
        tmp_path,
        f'[alert]\nntfy_url = "https://ntfy.sh"\ntopic = "{topic}"\n',
    )

    with pytest.raises(ConfigError, match="alert.topic must match") as excinfo:
        load_config(path)
    assert topic not in str(excinfo.value) or topic == ""


@pytest.mark.parametrize(
    "url",
    ["", "ntfy.sh", "ftp://ntfy.sh", "https://", "https:///path"],
)
def test_invalid_alert_url_rejected(tmp_path: Path, url: str) -> None:
    path = _write_config(
        tmp_path,
        f'[alert]\nntfy_url = "{url}"\ntopic = "topic"\n',
    )

    with pytest.raises(ConfigError, match="alert.ntfy_url"):
        load_config(path)


def test_invalid_alert_token_rejected(tmp_path: Path) -> None:
    path = _write_config(
        tmp_path,
        '[alert]\nntfy_url = "https://ntfy.sh"\ntopic = "topic"\ntoken = ""\n',
    )

    with pytest.raises(ConfigError, match="alert.token"):
        load_config(path)


def test_alert_table_must_be_a_table(tmp_path: Path) -> None:
    path = _write_config(tmp_path, 'alert = "not a table"\n')

    with pytest.raises(ConfigError, match="\\[alert\\] must be a table"):
        load_config(path)


def test_alert_error_does_not_echo_topic_or_token(tmp_path: Path) -> None:
    path = _write_config(
        tmp_path,
        '[alert]\nntfy_url = "ftp://ntfy.sh"\ntopic = "secret-topic"\n'
        'token = "secret-token"\n',
    )

    with pytest.raises(ConfigError) as excinfo:
        load_config(path)

    message = str(excinfo.value)
    assert "secret-topic" not in message
    assert "secret-token" not in message
