from datetime import datetime, timezone
from pathlib import Path
import pandas as pd


def generate_incident_markdown(row: pd.Series, blocklist_path: Path) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    source_ip = str(row["source_ip"])

    is_blocked_in_fw = False
    if blocklist_path.exists():
        prefix = f"{source_ip} |"
        is_blocked_in_fw = any(
            line.startswith(prefix)
            for line in blocklist_path.read_text(encoding="utf-8").splitlines()
        )

    fw_enforcement = (
        f"ACTIVE BLOCK (`{source_ip}` enforced in `{blocklist_path.name}`)"
        if is_blocked_in_fw
        else "Not currently listed in active firewall blocklist"
    )

    return f"""# 🛡️ SOC Incident Investigation Report — `{row['event_id']}`

**Generated At:** {generated_at}  
**Current Case Status:** `{row['status']}`  

---

## 1. Executive Triage Summary
* **Verdict:** `{row['verdict']}`
* **Severity Level:** `{row['severity']}`
* **AI Confidence Score:** `{row['confidence_score']}%`
* **MITRE ATT&CK Mapping:** `{row['mitre_technique_id']}` — **{row['mitre_technique_name']}** (*Tactic: {row['mitre_tactic']}*)

### Analyst Assessment
> {row['summary']}

---

## 2. Technical Telemetry & Threat Intelligence
| Attribute | Observed Value |
| :--- | :--- |
| **Event ID** | `{row['event_id']}` |
| **Event Timestamp** | `{row['timestamp']}` |
| **Source IP Address** | `{source_ip}` |
| **Geolocation (Country)** | `{row['country_code']}` |
| **AbuseIPDB Confidence** | `{row['abuse_score']}/100` |
| **Target Host** | `{row['destination_host']}` |
| **Affected Account** | `{row['user']}` |

---

## 3. SOAR Containment & Recommended Actions
* **Firewall Policy Enforcement:** {fw_enforcement}
* **Recommended Remediation Playbook:**
  {row['recommended_action']}

---
*Report generated automatically by AI SOC Triage & Incident Response Platform.*
"""