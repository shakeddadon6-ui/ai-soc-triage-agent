import sqlite3
from contextlib import closing
from pathlib import Path

from src.models import RawSecurityLog, ThreatIntelReport, TriageResult

DB_PATH = Path("soc_alerts.db")
_CONNECT_TIMEOUT_SECONDS = 10.0


def _connect() -> sqlite3.Connection:
    """Open a SQLite connection using the current module-level DB_PATH."""
    return sqlite3.connect(DB_PATH, timeout=_CONNECT_TIMEOUT_SECONDS)


def init_db() -> None:
    """Ensure the SQLite database directory and analyzed_alerts table exist."""
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect()) as conn, conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS analyzed_alerts (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT,
                source_ip TEXT,
                destination_host TEXT,
                user TEXT,
                event_type TEXT,
                abuse_score INTEGER,
                country_code TEXT,
                verdict TEXT,
                severity TEXT,
                mitre_tactic TEXT,
                mitre_technique_id TEXT,
                mitre_technique_name TEXT,
                summary TEXT,
                recommended_action TEXT,
                confidence_score INTEGER,
                status TEXT DEFAULT 'Open'
            )
            """
        )


def is_event_processed(event_id: str) -> bool:
    """Return True if an alert with event_id is already stored."""
    with closing(_connect()) as conn, conn:
        row = conn.execute(
            "SELECT 1 FROM analyzed_alerts WHERE event_id = ?",
            (event_id,),
        ).fetchone()
        return row is not None


def save_alert(
    log: RawSecurityLog, intel: ThreatIntelReport, result: TriageResult
) -> None:
    """Insert or replace a triaged alert record in analyzed_alerts."""
    with closing(_connect()) as conn, conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO analyzed_alerts (
                event_id,
                timestamp,
                source_ip,
                destination_host,
                user,
                event_type,
                abuse_score,
                country_code,
                verdict,
                severity,
                mitre_tactic,
                mitre_technique_id,
                mitre_technique_name,
                summary,
                recommended_action,
                confidence_score,
                status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open')
            """,
            (
                log.event_id,
                log.timestamp,
                log.source_ip,
                log.destination_host,
                log.user,
                log.event_type,
                intel.abuse_confidence_score,
                intel.country_code,
                result.verdict,
                result.severity,
                result.mitre_tactic,
                result.mitre_technique_id,
                result.mitre_technique_name,
                result.summary,
                result.recommended_action,
                result.confidence_score,
            ),
        )


def update_alert_status(event_id: str, new_status: str) -> None:
    """Update the workflow status for a stored alert."""
    with closing(_connect()) as conn, conn:
        conn.execute(
            "UPDATE analyzed_alerts SET status = ? WHERE event_id = ?",
            (new_status, event_id),
        )
