from contextlib import closing
import sqlite3
from pathlib import Path
from src.models import RawSecurityLog, ThreatIntelReport

DB_PATH = Path("soc_alerts.db")


def get_correlation_context(log: RawSecurityLog, intel: ThreatIntelReport) -> str:
    if not DB_PATH.exists():
        return "No prior historical events in database."

    findings = []
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.row_factory = sqlite3.Row

        # 1. Check prior activity from the same Source IP
        ip_rows = conn.execute(
            "SELECT event_id, destination_host, verdict, severity, mitre_technique_id "
            "FROM analyzed_alerts WHERE source_ip = ? AND event_id != ?",
            (log.source_ip, log.event_id),
        ).fetchall()

        if ip_rows:
            hosts = sorted({r["destination_host"] for r in ip_rows})
            malicious_count = sum(1 for r in ip_rows if r["verdict"] == "True Positive")
            findings.append(
                f"REPEAT SOURCE IP: {log.source_ip} appeared in {len(ip_rows)} prior alert(s) "
                f"({malicious_count} confirmed True Positives) targeting host(s): {', '.join(hosts)}."
            )

        # 2. Check prior activity for the same User (Impossible Travel / Escalation)
        if log.user and log.user.lower() not in ("unknown", "system", "n/a"):
            user_rows = conn.execute(
                "SELECT event_id, source_ip, country_code, destination_host, verdict "
                "FROM analyzed_alerts WHERE user = ? AND event_id != ?",
                (log.user, log.event_id),
            ).fetchall()

            if user_rows:
                prior_countries = {r["country_code"] for r in user_rows if r["country_code"] not in ("N/A", "INTERNAL", None)}
                if intel.country_code not in ("N/A", "INTERNAL") and prior_countries and intel.country_code not in prior_countries:
                    findings.append(
                        f"IMPOSSIBLE TRAVEL / GEO ANOMALY: User '{log.user}' previously seen from "
                        f"{', '.join(prior_countries)}, now connecting from {intel.country_code} ({log.source_ip})."
                    )
                else:
                    findings.append(
                        f"USER HISTORY: User '{log.user}' has {len(user_rows)} prior alert(s) in database."
                    )

    if not findings:
        return "No correlated prior activity found for this IP or user."

    return " | ".join(findings)