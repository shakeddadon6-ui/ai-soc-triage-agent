import sqlite3
from contextlib import closing
from pathlib import Path

from src.models import RawSecurityLog, ThreatIntelReport

DB_PATH = Path("soc_alerts.db")
_CONNECT_TIMEOUT_SECONDS = 10.0
_IGNORED_USERS = frozenset({"unknown", "system", "n/a"})
_IGNORED_COUNTRIES = frozenset({"N/A", "INTERNAL", "", None})


def _connect() -> sqlite3.Connection:
    """Open a SQLite connection using the current module-level DB_PATH."""
    return sqlite3.connect(DB_PATH, timeout=_CONNECT_TIMEOUT_SECONDS)


def get_correlation_context(log: RawSecurityLog, intel: ThreatIntelReport) -> str:
    """Summarize prior IP and user activity from the alert history database."""
    if not Path(DB_PATH).exists():
        return "No prior historical events in database."

    findings: list[str] = []
    with closing(_connect()) as conn:
        conn.row_factory = sqlite3.Row

        # 1. Check prior activity from the same Source IP
        #    An event with no address carries "" (see windows_collector): matching
        #    that against the history would tie every unknown-address event to
        #    every other one and invent a repeat-source-IP finding.
        ip_key = (log.source_ip or "").strip()
        ip_rows = []
        if ip_key:
            ip_rows = conn.execute(
                "SELECT event_id, destination_host, verdict, severity, mitre_technique_id "
                "FROM analyzed_alerts WHERE source_ip = ? AND event_id != ?",
                (log.source_ip, log.event_id),
            ).fetchall()

        if ip_rows:
            hosts = sorted(
                {str(r["destination_host"]) for r in ip_rows if r["destination_host"]}
            )
            hosts_label = ", ".join(hosts) if hosts else "unknown-host"
            malicious_count = sum(1 for r in ip_rows if r["verdict"] == "True Positive")
            findings.append(
                f"REPEAT SOURCE IP: {log.source_ip} appeared in {len(ip_rows)} prior alert(s) "
                f"({malicious_count} confirmed True Positives) targeting host(s): {hosts_label}."
            )

        # 2. Check prior activity for the same User (Impossible Travel / Escalation)
        user_key = (log.user or "").strip().lower()
        if user_key and user_key not in _IGNORED_USERS:
            user_rows = conn.execute(
                "SELECT event_id, source_ip, country_code, destination_host, verdict "
                "FROM analyzed_alerts WHERE user = ? AND event_id != ?",
                (log.user, log.event_id),
            ).fetchall()

            if user_rows:
                prior_countries = sorted(
                    {
                        str(r["country_code"])
                        for r in user_rows
                        if r["country_code"] not in _IGNORED_COUNTRIES
                    }
                )
                if (
                    intel.country_code not in _IGNORED_COUNTRIES
                    and prior_countries
                    and intel.country_code not in prior_countries
                ):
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
