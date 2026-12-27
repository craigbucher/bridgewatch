"""Redact sensitive values before they are logged."""

import ipaddress
import logging
import re

_REDACTED_BRIDGE = "[REDACTED_BRIDGE]"
_REDACTED_FINGERPRINT = "[REDACTED_FINGERPRINT]"
_REDACTED_IP = "[REDACTED_IP]"

_BRIDGE_TRANSPORTS = (
    r"(?:obfs4|obfs3|obfs2|scramblesuit|webtunnel|snowflake"
    r"|meek(?:_lite|-azure)?|vanilla)"
)
_BRIDGE_LINE_RE = re.compile(
    rf"(?im)(?:"
    rf"^[ \t]*{_BRIDGE_TRANSPORTS}[ \t]+\S+[^\n]*"
    rf"|(?:^[ \t]*|(?<=\s))bridge[ \t]+\S+[^\n]*"
    rf")$"
)
_CERT_RE = re.compile(r"cert=\S+")
_FINGERPRINT_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
_IPV6_CANDIDATE_RE = re.compile(r"(?<![\w])(\[)?([0-9A-Fa-f:]*:[0-9A-Fa-f:.]+)(?(1)\])")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")


def _redact_ipv6(match: re.Match[str]) -> str:
    inner = match.group(2)
    trimmed = inner.rstrip(".")
    suffix = inner[len(trimmed) :]
    try:
        ipaddress.IPv6Address(trimmed)
    except ValueError:
        return match.group(0)
    return f"{_REDACTED_IP}{suffix}"


def redact(text: str) -> str:
    """Redact bridge lines, cert values, 40-hex fingerprints, and IP addresses."""
    result = _BRIDGE_LINE_RE.sub(_REDACTED_BRIDGE, text)
    result = _CERT_RE.sub("cert=[REDACTED]", result)
    result = _FINGERPRINT_RE.sub(_REDACTED_FINGERPRINT, result)
    result = _IPV6_CANDIDATE_RE.sub(_redact_ipv6, result)
    return _IPV4_RE.sub(_REDACTED_IP, result)


class RedactingFilter(logging.Filter):
    """Logging filter that redacts each record's formatted message."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Replace the formatted message with its redacted form."""
        record.msg = redact(record.getMessage())
        record.args = None
        return True
