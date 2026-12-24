"""Import real Wazuh alerts into the SOC triage pipeline.

The lab in ``lab/`` runs a full Wazuh stack (manager + indexer + dashboard);
see ``lab/REAL-RUN-2026-12-20.md`` for the recorded real run. This module is
the bridge from that SIEM to this platform: it parses Wazuh ``alerts.json``
output (one JSON object per line, or a JSON array) and maps each alert onto
the ``RawSecurityLog`` shape the triage engine already ingests, preserving
the Wazuh rule id/level and MITRE ATT&CK mapping as structured extras.

Everything here treats the input as untrusted: line/size caps, field
whitelisting, length caps, IP validation, control-character stripping.
Pure and offline — no network, no secrets, nothing stored.
"""

import ipaddress
import json
import logging
import re

from src.models import RawSecurityLog

logger = logging.getLogger(__name__)

MAX_ALERTS = 1000
MAX_LINE_CHARS = 20000
_MAX_ARRAY_CHARS = MAX_LINE_CHARS * 50
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.:-]+")
# Sentinel fallback when a Wazuh alert omits or corrupts srcip (not a socket bind).
_DEFAULT_SOURCE_IP = "0.0.0.0"  # noqa: S104  # nosec B104


def _clean(value: object, limit: int = 300, default: str = "") -> str:
    text = str(value if value is not None else default)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _clean_str_list(
    value: object, item_limit: int, max_items: int = 8
) -> list[str]:
    if isinstance(value, str):
        cleaned = _clean(value, item_limit)
        return [cleaned] if cleaned else []
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value[:max_items]:
        cleaned = _clean(item, item_limit)
        if cleaned:
            out.append(cleaned)
    return out


def _clamp_int(value: object, lo: int, hi: int, default: int = 0) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        logger.warning(
            "Invalid Wazuh integer value %r; defaulting to %d", value, default
        )
        return default
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError, OverflowError):
        logger.warning(
            "Invalid Wazuh integer value %r; defaulting to %d", value, default
        )
        return default


def _valid_ip(value: object, default: str = _DEFAULT_SOURCE_IP) -> str:
    cleaned = _clean(value, 45, default)
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        logger.warning(
            "Invalid Wazuh source IP %r; defaulting to %s", cleaned, default
        )
        return default


def severity_from_level(level: int) -> str:
    """Map a Wazuh rule level (0-15) onto the triage severity scale."""
    if level >= 12:
        return "Critical"
    if level >= 10:
        return "High"
    if level >= 7:
        return "Medium"
    return "Low"


def wazuh_alert_to_log(alert: dict) -> dict:
    """Map one Wazuh alert dict to a triage-ready record.

    Returns ``{"log": RawSecurityLog, "rule_id", "rule_level", "severity",
    "mitre": {...}}``. Raises ``ValueError`` for non-dict input.
    """
    if not isinstance(alert, dict):
        raise ValueError("wazuh alert must be a JSON object")
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}

    rule_id = _clean(rule.get("id"), 16, "0")
    level = _clamp_int(rule.get("level"), 0, 15)
    description = _clean(rule.get("description"), 200, "Wazuh alert")
    # Correlation rules (e.g. 5763 brute force) carry the burst size.
    frequency = _clamp_int(rule.get("frequency"), 0, 999)
    src_ip = _valid_ip(data.get("srcip") or data.get("src_ip"))
    user = _clean(data.get("dstuser") or data.get("srcuser"), 80, "unknown")
    host = _clean(agent.get("name"), 80, "wazuh.manager")
    timestamp = _clean(alert.get("timestamp"), 40, "1970-01-01T00:00:00Z")
    alert_id = _clean(alert.get("id"), 64, f"wazuh-{rule_id}-{timestamp}")
    full_log = _clean(alert.get("full_log"), 500)

    log = RawSecurityLog(
        event_id=_SAFE_ID.sub("-", alert_id),
        timestamp=timestamp,
        source_ip=src_ip,
        destination_host=host,
        user=user,
        event_type=f"WAZUH_RULE_{rule_id}",
        raw_message=(
            f"Wazuh rule {rule_id} (level {level}): {description}. {full_log}"
        ).strip()[:500],
        failed_attempts=frequency,
    )
    return {
        "log": log,
        "rule_id": rule_id,
        "rule_level": level,
        "severity": severity_from_level(level),
        "mitre": {
            "ids": _clean_str_list(mitre.get("id"), 16),
            "tactics": _clean_str_list(mitre.get("tactic"), 60),
            "techniques": _clean_str_list(mitre.get("technique"), 60),
        },
    }


def parse_wazuh_alerts(text: str) -> list[dict]:
    """Parse Wazuh ``alerts.json`` content (JSONL or a JSON array).

    Malformed lines are skipped, never fatal; output is capped at
    ``MAX_ALERTS`` and sorted worst-first by rule level.
    """
    if not isinstance(text, str) or not text.strip():
        return []
    stripped = text.strip()
    raw_alerts: list[object] = []
    if stripped.startswith("["):
        if len(stripped) > _MAX_ARRAY_CHARS:
            logger.warning(
                "Wazuh JSON array exceeds %d chars; skipping parse", _MAX_ARRAY_CHARS
            )
            return []
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                raw_alerts = parsed
            else:
                logger.warning("Expected a JSON array of Wazuh alerts")
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse Wazuh JSON array: %s", exc)
    else:
        for line_no, raw_line in enumerate(
            stripped.splitlines()[: MAX_ALERTS * 2], start=1
        ):
            line = raw_line.strip()
            if not line:
                continue
            if len(line) > MAX_LINE_CHARS:
                logger.warning(
                    "Line %d exceeds %d chars; skipping Wazuh alert",
                    line_no,
                    MAX_LINE_CHARS,
                )
                continue
            try:
                raw_alerts.append(json.loads(line))
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Line %d: skipping malformed Wazuh JSON (%s)", line_no, exc
                )
    records: list[dict] = []
    for alert in raw_alerts[:MAX_ALERTS]:
        try:
            records.append(wazuh_alert_to_log(alert))
        except ValueError as exc:
            logger.warning("Skipping invalid Wazuh alert: %s", exc)
    return sorted(records, key=lambda r: r["rule_level"], reverse=True)
