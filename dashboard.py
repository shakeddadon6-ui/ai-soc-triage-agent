import logging
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import pandas as pd
import streamlit as st

from main import BLOCKLIST_PATH, manual_containment, process_logs, run_pipeline
from src.database import DB_PATH, init_db, update_alert_status
from src.demo_triage import is_demo_mode
from src.log_parser import parse_uploaded_file
from src.report_generator import generate_incident_markdown
from src.windows_collector import collect_windows_events

logger = logging.getLogger(__name__)
_CONNECT_TIMEOUT_SECONDS = 10.0
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _inline_code(value: object) -> str:
    """Keep untrusted values from breaking out of Markdown inline code spans."""
    text = "" if value is None else str(value)
    return text.replace("`", "'").replace("\r", " ").replace("\n", " ")


def _safe_filename_part(value: object) -> str:
    """Sanitize an event identifier before embedding it in a download filename."""
    cleaned = _UNSAFE_FILENAME_RE.sub("_", str(value or "")).strip("._")
    return cleaned or "alert"


DEMO = is_demo_mode()
blocklist_path = Path(BLOCKLIST_PATH)

st.set_page_config(page_title="AI SOC Triage Dashboard", layout="wide")
init_db()

st.title("🛡️ AI SOC Triage & Incident Response Dashboard")
st.caption(
    "Automated Alert Enrichment, Stateful Correlation, MITRE ATT&CK Mapping & SOAR Containment"
)
if DEMO:
    st.info(
        "🧪 **Demo mode** — synthetic events, offline heuristic triage, no API keys, "
        "no network calls. Set `GEMINI_API_KEY` (and unset `SOC_DEMO_MODE`) for live AI triage."
    )

with st.sidebar:
    if not DEMO:
        st.header("🪟 Live Endpoint Sensor")
        if st.button("📡 Collect Live Windows Events", type="primary"):
            try:
                with st.spinner("Collecting live events from Windows Event Viewer..."):
                    win_logs = collect_windows_events(max_events=5)
            except (
                OSError,
                subprocess.SubprocessError,
                ValueError,
                RuntimeError,
            ) as exc:
                logger.warning("Windows collector failed: %s", exc)
                st.error(f"Windows collector error: {exc}")
            else:
                if not win_logs:
                    st.warning("No recent Windows events returned.")
                else:
                    try:
                        with st.spinner(
                            f"Analyzing {len(win_logs)} live Windows events with AI..."
                        ):
                            added = process_logs(win_logs)
                    except Exception as exc:
                        logger.exception("Failed to analyze live Windows events")
                        st.error(
                            f"Failed to analyze Windows events ({type(exc).__name__}). "
                            "Check server logs for details."
                        )
                    else:
                        st.success(
                            f"Collected {len(win_logs)} events ({added} newly analyzed)."
                        )
                        st.rerun()

        st.divider()
        st.header("📤 Upload Real Logs")
        uploaded_file = st.file_uploader(
            "Upload JSON or CSV security logs", type=["json", "csv"]
        )
        if uploaded_file is not None and st.button("🚀 Analyze Uploaded File"):
            try:
                logs = parse_uploaded_file(uploaded_file)
            except (
                ValueError,
                OSError,
                pd.errors.EmptyDataError,
                pd.errors.ParserError,
            ) as exc:
                logger.warning("Failed to parse uploaded file: %s", exc)
                st.error(f"Failed to parse file: {exc}")
            else:
                if not logs:
                    st.warning("No valid events found in the uploaded file.")
                else:
                    try:
                        with st.spinner(
                            f"Analyzing {len(logs)} events with AI & Correlation Engine..."
                        ):
                            added = process_logs(logs)
                    except Exception as exc:
                        logger.exception("Failed to analyze uploaded log file")
                        st.error(
                            f"Failed to analyze uploaded events ({type(exc).__name__}). "
                            "Check server logs for details."
                        )
                    else:
                        st.success(f"Done! {added} new alerts analyzed.")
                        st.rerun()

    st.divider()
    st.header("⚙️ Demo Controls")
    if st.button(
        "🔄 Run Demo Triage on Synthetic Logs"
        if DEMO
        else "🔄 Run AI Triage on Sample Logs"
    ):
        with st.spinner("Enriching & analyzing logs..."):
            run_pipeline()
        st.rerun()

    if st.button("🗑️ Reset Database & Blocklist"):
        with (
            closing(
                sqlite3.connect(DB_PATH, timeout=_CONNECT_TIMEOUT_SECONDS)
            ) as conn,
            conn,
        ):
            conn.execute("DELETE FROM analyzed_alerts")
        blocklist_path.unlink(missing_ok=True)
        st.rerun()

with closing(sqlite3.connect(DB_PATH, timeout=_CONNECT_TIMEOUT_SECONDS)) as conn:
    df = pd.read_sql_query(
        "SELECT * FROM analyzed_alerts ORDER BY timestamp DESC", conn
    )

if df.empty:
    st.warning(
        "No alerts in database yet. Collect Windows events, upload a log file, or run sample logs in the sidebar."
    )
    st.stop()

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Alerts", len(df))
col2.metric("True Positives", int((df["verdict"] == "True Positive").sum()))
col3.metric("False Positives Filtered", int((df["verdict"] == "False Positive").sum()))
col4.metric("High / Critical", int(df["severity"].isin(["High", "Critical"]).sum()))

st.divider()
st.subheader("Analyzed Security Alerts")
st.dataframe(
    df[
        [
            "event_id",
            "timestamp",
            "severity",
            "verdict",
            "source_ip",
            "destination_host",
            "mitre_technique_id",
            "mitre_technique_name",
            "status",
        ]
    ],
    width="stretch",
    hide_index=True,
)

st.divider()
st.subheader("Incident Investigation & SOAR Actions")

selected_id = st.selectbox("Select Event ID to inspect:", df["event_id"].tolist())
row = df[df["event_id"] == selected_id].iloc[0]

left, right = st.columns([2, 1])
with left:
    st.markdown(
        f"**Verdict:** `{_inline_code(row['verdict'])}` | "
        f"**Severity:** `{_inline_code(row['severity'])}` | "
        f"**Confidence:** `{_inline_code(row['confidence_score'])}%`"
    )
    st.markdown(
        f"**MITRE ATT&CK:** `{_inline_code(row['mitre_technique_id'])}` — "
        f"{row['mitre_technique_name']} (*{row['mitre_tactic']}*)"
    )
    st.info(f"**Analyst Summary:** {row['summary']}")
    st.success(f"**Recommended Action:** {row['recommended_action']}")

with right:
    st.markdown(
        f"**Source IP:** `{_inline_code(row['source_ip'])}` ({row['country_code']})"
    )
    st.markdown(f"**AbuseIPDB Score:** `{_inline_code(row['abuse_score'])}/100`")
    st.markdown(
        f"**Target Host:** `{_inline_code(row['destination_host'])}` "
        f"(`{_inline_code(row['user'])}`)"
    )
    st.markdown(f"**Current Status:** `{_inline_code(row['status'])}`")

    if st.button("🚫 Block IP & Isolate Host (SOAR)", type="primary"):
        contained, status = manual_containment(
            selected_id, row["source_ip"], simulate=DEMO
        )
        if contained:
            st.rerun()
        else:
            st.warning(status)

    if st.button("✅ Mark as False Positive / Closed"):
        update_alert_status(selected_id, "Closed - Benign")
        st.rerun()

    report_md = generate_incident_markdown(row, blocklist_path)
    st.download_button(
        label="📥 Download Incident Report (Markdown)",
        data=report_md,
        file_name=f"incident_report_{_safe_filename_part(selected_id)}.md",
        mime="text/markdown",
    )

st.divider()
st.subheader("🧱 Active SOAR Firewall Blocklist (`firewall_blocklist.txt`)")
blocklist_text = (
    blocklist_path.read_text(encoding="utf-8") if blocklist_path.exists() else ""
)
if blocklist_text.strip():
    st.code(blocklist_text, language="text")
else:
    st.caption(
        "No IPs blocked yet. Critical True Positives are auto-blocked, or you can block manually above."
    )
