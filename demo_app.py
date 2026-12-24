"""Public demo app — synthetic data only, safe to host anywhere.

Run locally:  streamlit run demo_app.py
Hosted:       see render.yaml / README "Live Demo" (Streamlit Community Cloud
              or Render free tier). No API keys, no network calls, no database,
              no file writes: every visitor gets the same in-memory run over
              the fictional events in src/demo_data.py, triaged by the offline
              heuristic in src/demo_triage.py.
"""

import re

import pandas as pd
import streamlit as st

from src.demo_data import get_demo_intel, get_demo_logs
from src.demo_triage import analyze_alert_demo

_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _single_line(value: object) -> str:
    """Flatten CR/LF so values cannot break Markdown line structure."""
    text = "" if value is None else str(value)
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _inline_code(value: object) -> str:
    """Keep values from breaking out of Markdown inline code spans."""
    return _single_line(value).replace("`", "'")


def _safe_filename_part(value: object) -> str:
    """Sanitize an event identifier before embedding it in a download filename."""
    cleaned = _UNSAFE_FILENAME_RE.sub("_", str(value or "")).strip("._")
    return cleaned or "alert"


def run_demo() -> pd.DataFrame:
    rows: list[dict[str, object]] = []
    seen_ips: dict[str, int] = {}
    for log in get_demo_logs():
        intel = get_demo_intel(log.source_ip)
        prior = seen_ips.get(log.source_ip, 0)
        correlation = (
            f"REPEAT SOURCE IP: {log.source_ip} appeared in {prior} prior alert(s)."
            if prior
            else "No correlated prior activity found for this IP."
        )
        seen_ips[log.source_ip] = prior + 1
        result = analyze_alert_demo(log, intel, correlation)
        rows.append(
            {
                "event_id": log.event_id,
                "timestamp": log.timestamp,
                "severity": result.severity,
                "verdict": result.verdict,
                "source_ip": log.source_ip,
                "country_code": intel.country_code,
                "abuse_score": intel.abuse_confidence_score,
                "destination_host": log.destination_host,
                "user": log.user,
                "event_type": log.event_type,
                "mitre_technique_id": result.mitre_technique_id,
                "mitre_technique_name": result.mitre_technique_name,
                "mitre_tactic": result.mitre_tactic,
                "summary": result.summary,
                "recommended_action": result.recommended_action,
                "confidence_score": result.confidence_score,
                "correlation": correlation,
            }
        )
    return pd.DataFrame(rows)


st.set_page_config(page_title="AI SOC Triage — Live Demo", layout="wide")
st.title("🛡️ AI SOC Triage & Incident Response — Live Demo")
st.info(
    "🧪 **Synthetic demo:** all events, IPs (RFC 5737 documentation and "
    "RFC 1918 private ranges), hosts and threat-intel values are fictional. "
    "Triage runs a transparent offline heuristic — no Gemini/API keys, no "
    "network, nothing is stored. Clone the repo and add your own keys for "
    "the full AI pipeline."
)

df = run_demo()

if df.empty:
    st.warning("No synthetic demo events available.")
    st.stop()

col1, col2, col3, col4 = st.columns(4)
col1.metric("Synthetic Alerts", len(df))
col2.metric("True Positives", int((df["verdict"] == "True Positive").sum()))
col3.metric("False Positives Filtered", int((df["verdict"] == "False Positive").sum()))
col4.metric("High / Critical", int(df["severity"].isin(["High", "Critical"]).sum()))

st.divider()
st.subheader("Triaged Synthetic Alerts")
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
            "confidence_score",
        ]
    ],
    width="stretch",
    hide_index=True,
)

st.divider()
st.subheader("Incident Investigation")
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
        f"{_single_line(row['mitre_technique_name'])} "
        f"(*{_single_line(row['mitre_tactic'])}*)"
    )
    st.info(f"**Analyst Summary:** {row['summary']}")
    st.success(f"**Recommended Action:** {row['recommended_action']}")
    st.caption(f"Correlation: {row['correlation']}")
with right:
    st.markdown(
        f"**Source IP:** `{_inline_code(row['source_ip'])}` "
        f"({_single_line(row['country_code'])}, synthetic)"
    )
    st.markdown(f"**Demo Abuse Score:** `{_inline_code(row['abuse_score'])}/100`")
    st.markdown(
        f"**Target Host:** `{_inline_code(row['destination_host'])}` "
        f"(`{_inline_code(row['user'])}`)"
    )
    st.markdown(f"**Event Type:** `{_inline_code(row['event_type'])}`")

report_md = f"""# SOC Incident Report — `{_inline_code(row['event_id'])}` (synthetic demo)

- **Verdict:** {_single_line(row['verdict'])} | **Severity:** {_single_line(row['severity'])} | **Confidence:** {_single_line(row['confidence_score'])}%
- **MITRE ATT&CK:** {_single_line(row['mitre_technique_id'])} — {_single_line(row['mitre_technique_name'])} ({_single_line(row['mitre_tactic'])})
- **Source:** {_single_line(row['source_ip'])} ({_single_line(row['country_code'])}, demo abuse score {_single_line(row['abuse_score'])}/100)
- **Target:** {_single_line(row['destination_host'])} / {_single_line(row['user'])}

## Summary
{row['summary']}

## Recommended action
{row['recommended_action']}

*Generated by the public synthetic demo — no real telemetry, no LLM.*
"""
st.download_button(
    label="📥 Download Incident Report (Markdown)",
    data=report_md,
    file_name=f"demo_incident_report_{_safe_filename_part(selected_id)}.md",
    mime="text/markdown",
)
