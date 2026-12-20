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
import re

from src.models import RawSecurityLog

MAX_ALERTS = 1000
MAX_LINE_CHARS = 20000
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.:-]+")


def _clean(value, limit=300, default=""):
    text = str(value if value is not None else default)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _clamp_int(value, lo, hi, default=0):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def _valid_ip(value, default="0.0.0.0"):
    try:
        return str(ipaddress.ip_address(_clean(value, 45, default)))
    except ValueError:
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
        raw_message=(f"Wazuh rule {rule_id} (level {level}): {description}. "
                     f"{full_log}").strip()[:500],
        failed_attempts=frequency,
    )
    return {
        "log": log,
        "rule_id": rule_id,
        "rule_level": level,
        "severity": severity_from_level(level),
        "mitre": {
            "ids": [_clean(i, 16) for i in (mitre.get("id") or [])][:8],
            "tactics": [_clean(t, 60) for t in (mitre.get("tactic") or [])][:8],
            "techniques": [_clean(t, 60)
                           for t in (mitre.get("technique") or [])][:8],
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
    raw_alerts: list = []
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped[: MAX_LINE_CHARS * 50])
            raw_alerts = parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            raw_alerts = []
    else:
        for line in stripped.splitlines()[:MAX_ALERTS * 2]:
            line = line.strip()
            if not line or len(line) > MAX_LINE_CHARS:
                continue
            try:
                raw_alerts.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    records = []
    for alert in raw_alerts[:MAX_ALERTS]:
        try:
            records.append(wazuh_alert_to_log(alert))
        except ValueError:
            continue
    return sorted(records, key=lambda r: r["rule_level"], reverse=True)
