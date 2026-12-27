"""Tests for log redaction."""

import pytest

from bridgewatch.redact import redact

FINGERPRINT_HEX = "0123456789ABCDEF0123456789ABCDEF01234567"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        pytest.param(
            "address 192.0.2.10 port 443",
            "address [REDACTED_IP] port 443",
            id="ipv4",
        ),
        pytest.param(
            "listen 192.0.2.10:443",
            "listen [REDACTED_IP]:443",
            id="ipv4-port",
        ),
        pytest.param(
            "address 192.0.2.10.",
            "address [REDACTED_IP].",
            id="ipv4-sentence-period",
        ),
        pytest.param(
            "address 2001:db8::1",
            "address [REDACTED_IP]",
            id="ipv6-compressed",
        ),
        pytest.param(
            "listen [2001:db8::1]:443",
            "listen [REDACTED_IP]:443",
            id="ipv6-bracketed",
        ),
        pytest.param(
            "address 2001:db8::1.",
            "address [REDACTED_IP].",
            id="ipv6-sentence-period",
        ),
        pytest.param(
            "mapped ::ffff:192.0.2.10",
            "mapped [REDACTED_IP]",
            id="ipv6-mapped-ipv4",
        ),
        pytest.param(
            f"fingerprint {FINGERPRINT_HEX}",
            "fingerprint [REDACTED_FINGERPRINT]",
            id="fingerprint-uppercase",
        ),
        pytest.param(
            f"fingerprint {FINGERPRINT_HEX.lower()}",
            "fingerprint [REDACTED_FINGERPRINT]",
            id="fingerprint-lowercase",
        ),
        pytest.param(
            f"Bridge obfs4 192.0.2.10:443 {FINGERPRINT_HEX} cert=secret iat-mode=0",
            "[REDACTED_BRIDGE]",
            id="bridge-line",
        ),
        pytest.param(
            f"obfs4 192.0.2.10:443 {FINGERPRINT_HEX} cert=secret iat-mode=0",
            "[REDACTED_BRIDGE]",
            id="bare-bridge-line",
        ),
        pytest.param(
            f"before\n  Bridge obfs4 192.0.2.10:443 {FINGERPRINT_HEX} "
            "cert=secret\nafter",
            "before\n[REDACTED_BRIDGE]\nafter",
            id="bridge-line-in-multiline-value",
        ),
        pytest.param(
            f"prefix Bridge obfs4 192.0.2.10:443 {FINGERPRINT_HEX} "
            "cert=secret iat-mode=0",
            "prefix [REDACTED_BRIDGE]",
            id="prefixed-bridge-line",
        ),
        pytest.param(
            "ServerTransportOptions obfs4 cert=abc123 iat-mode=0",
            "ServerTransportOptions obfs4 cert=[REDACTED] iat-mode=0",
            id="cert-outside-bridge-line",
        ),
        pytest.param(
            "The transport needs cert=abc123 to connect.",
            "The transport needs cert=[REDACTED] to connect.",
            id="cert-in-sentence",
        ),
        pytest.param(
            f"ip 192.0.2.10 fp {FINGERPRINT_HEX}",
            "ip [REDACTED_IP] fp [REDACTED_FINGERPRINT]",
            id="multiple-values",
        ),
        pytest.param(
            "uptime=86400 bootstrap=Done clock 12:34:56",
            "uptime=86400 bootstrap=Done clock 12:34:56",
            id="non-sensitive",
        ),
    ],
)
def test_redact(raw: str, expected: str) -> None:
    assert redact(raw) == expected
