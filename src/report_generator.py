from datetime import UTC, datetime
from pathlib import Path

import pandas as pd


def _single_line(value: object) -> str:
    """Flatten CR/LF so untrusted values cannot break Markdown line structure."""
    text = "" if value is None else str(value)
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _inline_code(value: object) -> str:
    """Keep untrusted values from breaking out of Markdown inline code spans."""
    return _single_line(value).replace("`", "'")


def _table_code(value: object) -> str:
    """Sanitize untrusted values embedded inside Markdown table code spans."""
    return _inline_code(value).replace("|", "\\|")


def _blockquote(value: object) -> str:
    """Keep multi-line text contained inside a Markdown blockquote."""
    text = "" if value is None else str(value)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n> ".join(lines)


def _indented_text(value: object) -> str:
    """Keep multi-line remediation text aligned under its bullet item."""
    text = "" if value is None else str(value)
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "\n  ".join(lines)


def generate_incident_markdown(row: pd.Series, blocklist_path: Path | str) -> str:
    """Render a triaged alert row and firewall status as a Markdown incident report."""
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    raw_source_ip = "" if row["source_ip"] is None else str(row["source_ip"]).strip()
    blocklist = Path(blocklist_path)

    is_blocked_in_fw = False
    if raw_source_ip and blocklist.exists():
        prefix = f"{raw_source_ip} |"
        is_blocked_in_fw = any(
            line.startswith(prefix)
            for line in blocklist.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        )

    fw_enforcement = (
        f"ACTIVE BLOCK (`{_inline_code(raw_source_ip)}` enforced in `{_inline_code(blocklist.name)}`)"
        if is_blocked_in_fw
        else "Not currently listed in active firewall blocklist"
    )

    return f"""# 🛡️ SOC Incident Investigation Report — `{_inline_code(row['event_id'])}`

**Generated At:** {generated_at}  
**Current Case Status:** `{_inline_code(row['status'])}`  

---

## 1. Executive Triage Summary
- **Verdict:** `{_inline_code(row['verdict'])}`
- **Severity Level:** `{_inline_code(row['severity'])}`
- **AI Confidence Score:** `{_inline_code(row['confidence_score'])}%`
- **MITRE ATT&CK Mapping:** `{_inline_code(row['mitre_technique_id'])}` — **{_single_line(row['mitre_technique_name'])}** (*Tactic: {_single_line(row['mitre_tactic'])}*)

### Analyst Assessment
> {_blockquote(row['summary'])}

---

## 2. Technical Telemetry & Threat Intelligence
| Attribute | Observed Value |
| :--- | :--- |
| **Event ID** | `{_table_code(row['event_id'])}` |
| **Event Timestamp** | `{_table_code(row['timestamp'])}` |
| **Source IP Address** | `{_table_code(raw_source_ip)}` |
| **Geolocation (Country)** | `{_table_code(row['country_code'])}` |
| **AbuseIPDB Confidence** | `{_table_code(row['abuse_score'])}/100` |
| **Target Host** | `{_table_code(row['destination_host'])}` |
| **Affected Account** | `{_table_code(row['user'])}` |

---

## 3. SOAR Containment & Recommended Actions
- **Firewall Policy Enforcement:** {fw_enforcement}
- **Recommended Remediation Playbook:**
  {_indented_text(row['recommended_action'])}

---
*Report generated automatically by AI SOC Triage & Incident Response Platform.*
"""
