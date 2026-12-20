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
import re

from src.models import RawSecurityLog

MAX_ENCODED_CHARS = 4096
_MAX_STR = 300
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.:-]+")


def _clean(value, limit=_MAX_STR, default=""):
    text = str(value if value is not None else default)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _clamp_int(value, lo, hi, default=0):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def radar_event_to_log(event: dict) -> tuple[RawSecurityLog, int]:
    """Validate one radar-exported event dict.

    Returns ``(log, abuse_score)`` where ``abuse_score`` is the radar risk
    score (0-100) mapped onto the threat-intel scale the demo triage uses.
    Raises ``ValueError`` for anything that is not a dict.
    """
    if not isinstance(event, dict):
        raise ValueError("radar event must be a JSON object")
    source_ip = _clean(event.get("source_ip") or event.get("src_ip"), 45, "0.0.0.0")
    try:
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        source_ip = "0.0.0.0"
    event_id = _SAFE_ID.sub("-", _clean(event.get("event_id"), 64, "RADAR-EVENT"))
    log = RawSecurityLog(
        event_id=event_id,
        timestamp=_clean(event.get("timestamp"), 40, "1970-01-01T00:00:00Z"),
        source_ip=source_ip,
        destination_host=_clean(
            event.get("destination_host") or event.get("dst_host"), 80, "radar-host"),
        user=_clean(event.get("user") or event.get("username"), 80, "radar-sensor"),
        event_type=_clean(event.get("event_type") or event.get("type"), 80,
                          "RADAR_HIGH_RISK_CONNECTION"),
        raw_message=_clean(event.get("raw_message") or event.get("message"), 500,
                           "Suspicious connection exported by 3D Cyber Radar."),
        failed_attempts=_clamp_int(event.get("failed_attempts"), 0, 999),
    )
    abuse = _clamp_int(event.get("abuse", event.get("risk_score")), 0, 100)
    return log, abuse


def parse_radar_payload(encoded: str) -> tuple[RawSecurityLog, int]:
    """Decode a ``?radar_event=`` base64url payload into a validated log."""
    if not isinstance(encoded, str) or not encoded or len(encoded) > MAX_ENCODED_CHARS:
        raise ValueError("radar payload missing or too large")
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        event = json.loads(raw.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("radar payload is not valid base64url JSON") from exc
    return radar_event_to_log(event)
