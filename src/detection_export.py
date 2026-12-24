"""Export a triaged alert as Sigma and YARA detection rules.

Pure standard library, fully offline and deterministic: the same alert always
produces byte-identical rules (the Sigma ``id`` is a UUIDv5 derived from the
event id + technique), which makes the output reviewable in git and safe to
diff in a pull request.

Security notes
--------------
Alert fields are attacker-influenced (usernames, command lines, hostnames),
so every value embedded in a rule is treated as untrusted:

- control characters are stripped and lengths are capped;
- credential-looking ``key=value`` pairs in free text are redacted before
  they can leak into a shared rule;
- YAML strings are emitted JSON-quoted (valid YAML), and YARA strings are
  escaped byte-by-byte, so a crafted message cannot break out of its string
  and inject extra rule logic;
- the MITRE technique id and severity/verdict are validated against an
  allow-list and rejected otherwise.

The generated rules are *starting points* for a detection engineer: status
is ``test`` and they should be tuned against local telemetry before being
promoted to production.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from datetime import date
from typing import Any

_SEVERITY_TO_SIGMA_LEVEL = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
}
_VERDICTS = {"True Positive", "False Positive", "Suspicious"}
_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"password|passwd|secret)\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|\S+)|\bbearer\s+\S+"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_MAX_TEXT = 300

# Indicator tokens worth hunting for, matched case-insensitively against the
# alert text. Deliberately a fixed allow-list: arbitrary substrings of an
# attacker-controlled message never become rule strings verbatim beyond the
# single redacted excerpt.
_INDICATOR_TOKENS = (
    "powershell",
    "-enc",
    "-nop",
    "hidden",
    "vssadmin",
    "shadow copy",
    "bcdedit",
    "mimikatz",
    "sekurlsa",
    "rundll32",
    "certutil",
    "bitsadmin",
    "failed password",
    "authentication failure",
    "txt-record",
    "dns tunnel",
    "port scan",
    "recon sweep",
    "privileged",
    "vault read",
    "ransom",
    "encrypt",
)

_LOG_SOURCE_BY_HINT = (
    (("powershell", "process", "cmd.exe", "rundll32"), ("windows", "process_creation")),
    (("dns",), ("network", "dns")),
    (("ssh", "auth", "login", "vpn"), ("linux", "authentication")),
    (("port_scan", "port scan", "recon"), ("network", "firewall")),
)


def _field(alert: Any, name: str, default: Any = "") -> Any:
    if isinstance(alert, Mapping):
        value = alert.get(name, default)
    else:
        value = getattr(alert, name, default)
    return default if value is None else value


def _clean(value: Any, limit: int = _MAX_TEXT) -> str:
    text = _CONTROL_RE.sub(" ", str(value))
    text = _SECRET_RE.sub(lambda m: f"{m.group(1) or 'bearer'}=<redacted>", text)
    return " ".join(text.split())[:limit]


def _validate(alert: Any) -> dict[str, str]:
    technique = str(_field(alert, "mitre_technique_id")).strip().upper()
    if not _TECHNIQUE_RE.fullmatch(technique):
        raise ValueError(f"invalid MITRE technique id: {technique!r}")
    severity = str(_field(alert, "severity", "Medium")).strip().title()
    if severity not in _SEVERITY_TO_SIGMA_LEVEL:
        raise ValueError(f"invalid severity: {severity!r}")
    verdict = str(_field(alert, "verdict", "Suspicious")).strip()
    if verdict not in _VERDICTS:
        raise ValueError(f"invalid verdict: {verdict!r}")
    return {"technique": technique, "severity": severity, "verdict": verdict}


def _indicators(alert: Any) -> list[str]:
    text = (
        f"{_field(alert, 'event_type')} {_field(alert, 'raw_message')}"
    ).lower()
    return [token for token in _INDICATOR_TOKENS if token in text]


def _tactic_slug(tactic: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", tactic.lower()).strip("_")
    return slug or "unknown_tactic"


def _rule_date(alert: Any) -> str:
    timestamp = str(_field(alert, "timestamp"))
    match = re.match(r"^(\d{4})-(\d{2})-(\d{2})", timestamp)
    if match:
        year, month, day = (int(part) for part in match.groups())
        try:
            return date(year, month, day).strftime("%Y/%m/%d")
        except ValueError:
            return "2026/01/01"
    return "2026/01/01"


def _yaml_str(value: str) -> str:
    """JSON double-quoted strings are valid YAML scalars."""
    return json.dumps(value, ensure_ascii=False)


def export_sigma_rule(alert: Any) -> str:
    """Return a Sigma YAML rule hunting for alerts like ``alert``."""
    meta = _validate(alert)
    technique = meta["technique"]
    event_id = _clean(_field(alert, "event_id", "unknown"), 80) or "unknown"
    tech_name = _clean(_field(alert, "mitre_technique_name", technique), 80)
    tactic = _clean(_field(alert, "mitre_tactic", "Unknown"), 60)
    summary = _clean(_field(alert, "summary")) or (
        f"Generated from triaged alert {event_id} "
        f"({meta['verdict']}, {meta['severity']})."
    )
    level = _SEVERITY_TO_SIGMA_LEVEL[meta["severity"]]
    if meta["verdict"] == "False Positive":
        level = "informational"

    hint_text = (
        f"{_field(alert, 'event_type')} {_field(alert, 'raw_message')}"
    ).lower()
    product, category = "generic", "application"
    for hints, source in _LOG_SOURCE_BY_HINT:
        if any(hint in hint_text for hint in hints):
            product, category = source
            break

    rule_id = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"ai-soc-triage-agent:{event_id}:{technique}",
    )
    selection: list[tuple[str, str]] = []
    for sigma_field, alert_field in (
        ("EventType", "event_type"),
        ("SourceIp", "source_ip"),
        ("DestinationHost", "destination_host"),
        ("User", "user"),
    ):
        value = _clean(_field(alert, alert_field), 120)
        if value:
            selection.append((sigma_field, value))
    keywords = _indicators(alert)

    host = _clean(_field(alert, "destination_host"), 60) or "unknown host"
    title = f"SOC triage: {tech_name} ({technique}) on {host}"
    lines = [
        f"title: {_yaml_str(title)}",
        f"id: {rule_id}",
        "status: test",
        f"description: {_yaml_str(summary)}",
        "references:",
        f"    - https://attack.mitre.org/techniques/{technique.replace('.', '/')}/",
        "author: AI SOC Triage Agent (generated from triaged alert, review before use)",
        f"date: {_rule_date(alert)}",
        "logsource:",
        f"    product: {product}",
        f"    category: {category}",
        "detection:",
    ]
    if selection:
        lines.append("    selection:")
        for sigma_field, value in selection:
            lines.append(f"        {sigma_field}: {_yaml_str(value)}")
        if keywords:
            lines.append("    keywords:")
            for keyword in keywords:
                lines.append(f"        - {_yaml_str(keyword)}")
            lines.append("    condition: selection and keywords")
        else:
            lines.append("    condition: selection")
    else:
        fallback_keywords = keywords or [
            _clean(_field(alert, "raw_message"), 160) or technique
        ]
        lines.append("    keywords:")
        for keyword in fallback_keywords:
            lines.append(f"        - {_yaml_str(keyword)}")
        lines.append("    condition: keywords")
    lines += [
        "falsepositives:",
        "    - Legitimate administration or authorized testing matching the same pattern",
        f"level: {level}",
        "tags:",
        f"    - attack.{_tactic_slug(tactic)}",
        f"    - attack.{technique.lower()}",
        "",
    ]
    return "\n".join(lines)


def _yara_escape(value: str) -> str:
    out = []
    for char in value:
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif 0x20 <= ord(char) < 0x7F:
            out.append(char)
        else:
            for byte in char.encode("utf-8"):
                out.append(f"\\x{byte:02x}")
    return "".join(out)


def export_yara_rule(alert: Any) -> str:
    """Return a YARA rule matching the alert's textual indicators."""
    meta = _validate(alert)
    technique = meta["technique"]
    event_id = _clean(_field(alert, "event_id", "unknown"), 80) or "unknown"
    tech_name = _clean(_field(alert, "mitre_technique_name", technique), 80)
    tactic = _clean(_field(alert, "mitre_tactic", "Unknown"), 60)
    rule_name = re.sub(
        r"[^A-Za-z0-9_]", "_", f"SOC_{technique.replace('.', '_')}_{event_id}"
    )
    if rule_name[0].isdigit():
        rule_name = f"R_{rule_name}"

    strings: list[str] = []
    indicators = _indicators(alert)
    for token in indicators:
        strings.append(token)
    excerpt = _clean(_field(alert, "raw_message"), 160)
    if excerpt and excerpt.lower() not in [s.lower() for s in strings]:
        strings.append(excerpt)
    if not strings:
        strings.append(_clean(_field(alert, "event_type"), 80) or technique)

    description = f"Generated from triaged alert {event_id}: {tech_name}"
    lines = [
        f"rule {rule_name}",
        "{",
        "    meta:",
        f'        description = "{_yara_escape(description)}"',
        f'        mitre_technique = "{technique}"',
        f'        mitre_tactic = "{_yara_escape(tactic)}"',
        f'        severity = "{meta["severity"]}"',
        f'        verdict = "{meta["verdict"]}"',
        '        author = "AI SOC Triage Agent (generated, review before use)"',
        "    strings:",
    ]
    for index, value in enumerate(strings):
        lines.append(f'        $s{index} = "{_yara_escape(value)}" ascii wide nocase')
    condition = "2 of them" if len(strings) >= 2 else "$s0"
    lines += ["    condition:", f"        {condition}", "}", ""]
    return "\n".join(lines)


def export_detection_pack(alert: Any) -> dict[str, str]:
    """Return ``{filename: content}`` for the Sigma + YARA pair."""
    meta = _validate(alert)
    raw_event_id = _clean(_field(alert, "event_id", "alert"), 80)
    event_id = re.sub(r"[^A-Za-z0-9_-]", "_", raw_event_id).strip("_") or "alert"
    stem = f"{event_id}_{meta['technique'].replace('.', '_')}".lower()
    return {
        f"{stem}.sigma.yml": export_sigma_rule(alert),
        f"{stem}.yar": export_yara_rule(alert),
    }
