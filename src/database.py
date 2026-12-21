from contextlib import closing
import sqlite3
from pathlib import Path
from src.models import RawSecurityLog, ThreatIntelReport, TriageResult

DB_PATH = Path("soc_alerts.db")

def init_db():
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("""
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
        """)

def is_event_processed(event_id: str) -> bool:
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        row = conn.execute(
            "SELECT 1 FROM analyzed_alerts WHERE event_id = ?", (event_id,)
        ).fetchone()
        return row is not None

def save_alert(log: RawSecurityLog, intel: ThreatIntelReport, result: TriageResult):
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("""
            INSERT OR REPLACE INTO analyzed_alerts VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open'
            )
        """, (
            log.event_id, log.timestamp, log.source_ip, log.destination_host,
            log.user, log.event_type, intel.abuse_confidence_score, intel.country_code,
            result.verdict, result.severity, result.mitre_tactic,
            result.mitre_technique_id, result.mitre_technique_name,
            result.summary, result.recommended_action, result.confidence_score
        ))

def update_alert_status(event_id: str, new_status: str):
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute(
            "UPDATE analyzed_alerts SET status = ? WHERE event_id = ?",
            (new_status, event_id)
        )