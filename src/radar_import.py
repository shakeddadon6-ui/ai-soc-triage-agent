"""Import a suspicious event exported by 3D Cyber Radar.

The radar (https://github.com/shakeddadon6-ui/3d-cyber-radar) exports events
in exactly the JSON shape this platform already ingests
(``RawSecurityLog`` fields, plus ``abuse``/``risk_score`` extras the upload
parser ignores). The live demo receives one event as
``?radar_event=<base64url JSON>``; this module is the Python equivalent for
the CLI/dashboard path.

Everything here treats the payload as untrusted: size-capped, field
whitelisted, length-capped, IP-validated, numbers clamped. No network, no
secrets, nothing stored.
"""

import base64
import binascii
import ipaddress
import json
import logging
import math
import re

from src.models import RawSecurityLog

logger = logging.getLogger(__name__)

MAX_ENCODED_CHARS = 4096
_MAX_STR = 300
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.:-]+")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
# Sentinel fallback when a radar event omits or corrupts source_ip (not a socket bind).
_DEFAULT_SOURCE_IP = "0.0.0.0"  # noqa: S104  # nosec B104


def _clean(value: object, limit: int = _MAX_STR, default: str = "") -> str:
    text = str(value if value is not None else default)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _clamp_int(value: object, lo: int, hi: int, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, str):
        value = value.strip()
        if not re.fullmatch(r"[+-]?[0-9]+(?:\.[0-9]+)?", value):
            return default
        value = float(value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    # JSON integers can exceed the browser's finite Number range.
    try:
        finite = math.isfinite(value)
    except OverflowError:
        return default
    if not finite:
        return default
    return max(lo, min(hi, int(value)))


def _source_ip(event: dict) -> str:
    # Validate before display cleanup or truncation can change the indicator.
    source = event.get("source_ip")
    if not isinstance(source, str) or not source.strip():
        source = event.get("src_ip")
    if not isinstance(source, str):
        return _DEFAULT_SOURCE_IP
    source = source.strip()
    if len(source) > 45 or "%" in source:
        return _DEFAULT_SOURCE_IP
    try:
        return str(ipaddress.ip_address(source))
    except ValueError:
        logger.warning("Invalid radar source_ip; using the fallback address")
        return _DEFAULT_SOURCE_IP


def radar_event_to_log(event: dict) -> tuple[RawSecurityLog, int]:
    """Validate one radar-exported event dict.

    Returns ``(log, abuse_score)`` where ``abuse_score`` is the radar risk
    score (0-100) mapped onto the threat-intel scale the demo triage uses.
    Raises ``ValueError`` for anything that is not a dict.
    """
    if not isinstance(event, dict):
        raise ValueError("radar event must be a JSON object")
    event_id = _SAFE_ID.sub("-", _clean(event.get("event_id"), 64, "RADAR-EVENT"))
    log = RawSecurityLog(
        event_id=event_id,
        timestamp=_clean(event.get("timestamp"), 40, "1970-01-01T00:00:00Z"),
        source_ip=_source_ip(event),
        destination_host=_clean(
            event.get("destination_host") or event.get("dst_host"), 80, "radar-host"
        ),
        user=_clean(event.get("user") or event.get("username"), 80, "radar-sensor"),
        event_type=_clean(
            event.get("event_type") or event.get("type"),
            80,
            "RADAR_HIGH_RISK_CONNECTION",
        ),
        raw_message=_clean(
            event.get("raw_message") or event.get("message"),
            500,
            "Suspicious connection exported by 3D Cyber Radar.",
        ),
        failed_attempts=_clamp_int(event.get("failed_attempts"), 0, 999),
    )
    raw_abuse = event.get("abuse")
    if raw_abuse is None or raw_abuse == "":
        raw_abuse = event.get("risk_score")
    abuse = _clamp_int(raw_abuse, 0, 100)
    return log, abuse


def _reject_constant(_value: str) -> None:
    raise ValueError("non-standard JSON numeric constant")


def parse_radar_payload(encoded: str) -> tuple[RawSecurityLog, int]:
    """Decode a ``?radar_event=`` base64url payload into a validated log."""
    if (
        not isinstance(encoded, str)
        or not encoded
        or len(encoded) > MAX_ENCODED_CHARS
        or ("=" in encoded and len(encoded) % 4 != 0)
        or not _BASE64URL_RE.fullmatch(encoded)
    ):
        raise ValueError("radar payload missing, invalid, or too large")
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        event = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (
        binascii.Error,
        UnicodeDecodeError,
        RecursionError,
        ValueError,
    ) as exc:
        raise ValueError("radar payload is not valid base64url JSON") from exc
    return radar_event_to_log(event)
