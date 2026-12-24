"""Deterministic, offline demo triage — no LLM, no API key, no network.

Used automatically when ``GEMINI_API_KEY`` is not configured, or explicitly
with ``SOC_DEMO_MODE=1``. It applies transparent analyst-style heuristics
(failed-attempt volume, threat-intel score, known-bad process patterns,
correlation context) and returns the same ``TriageResult`` schema as the
Gemini engine, so the dashboard, correlation, SOAR blocklist, and reports all
behave identically. Verdicts are clearly labelled as demo heuristics; they are
for demonstration, not a substitute for the AI triage or a human analyst.
"""

import os

from src.models import RawSecurityLog, ThreatIntelReport, TriageResult

_SEVERITY_ORDER = ("Low", "Medium", "High", "Critical")


def is_demo_mode() -> bool:
    """Demo mode is on when explicitly requested or when no Gemini key exists."""
    flag = os.getenv("SOC_DEMO_MODE", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    return not os.getenv("GEMINI_API_KEY", "").strip()


def _escalate(severity: str) -> str:
    idx = _SEVERITY_ORDER.index(severity)
    return _SEVERITY_ORDER[min(idx + 1, len(_SEVERITY_ORDER) - 1)]


def analyze_alert_demo(
    log: RawSecurityLog,
    intel: ThreatIntelReport,
    correlation_context: str = "No correlated prior activity.",
) -> TriageResult:
    text = f"{log.event_type} {log.raw_message}".lower()
    score = intel.abuse_confidence_score
    failed = log.failed_attempts

    if "powershell" in text and ("-enc" in text or "hidden" in text or "-nop" in text):
        severity, verdict = "Critical", "True Positive"
        tactic, tech_id, tech_name = "Execution", "T1059.001", "PowerShell"
        summary = "Encoded, hidden PowerShell execution is a classic loader pattern; treat the host as potentially compromised."
        action = "Isolate the host, capture the decoded command line, and hunt for persistence and C2 beacons."
        confidence = 92
    elif "ransom" in text or "shadow copy" in text or "encrypt" in text:
        severity, verdict = "Critical", "True Positive"
        tactic, tech_id, tech_name = "Impact", "T1486", "Data Encrypted for Impact"
        summary = "Encryption / shadow-copy deletion indicators match ransomware staging."
        action = "Isolate the host immediately, preserve evidence, and start the ransomware playbook."
        confidence = 90
    elif "dns" in text and ("tunnel" in text or "txt" in text):
        severity, verdict = "High", "True Positive"
        tactic, tech_id, tech_name = "Command and Control", "T1071.004", "DNS"
        summary = "High-volume TXT queries to one rare domain are consistent with DNS tunneling or exfiltration."
        action = "Block the domain at the resolver, isolate the workstation, and review queried payloads."
        confidence = 84
    elif failed >= 20 or (failed >= 10 and score >= 50):
        severity = "Critical" if (score >= 80 or failed >= 40) else "High"
        verdict = "True Positive"
        tactic, tech_id, tech_name = "Credential Access", "T1110", "Brute Force"
        summary = (
            f"{failed} failed authentication attempts from a source with abuse score "
            f"{score}/100 indicate an active brute-force campaign against {log.destination_host}."
        )
        action = "Block the source IP at the perimeter, enforce MFA/key-only auth, and review successful logins."
        confidence = 94 if severity == "Critical" else 86
    elif "privileged" in text or "vault" in text:
        severity = "High" if score >= 40 else "Medium"
        verdict = "Suspicious" if score < 40 else "True Positive"
        tactic, tech_id, tech_name = "Persistence", "T1078", "Valid Accounts"
        summary = "Privileged access outside the normal pattern from a source with elevated abuse score needs verification."
        action = "Verify with the account owner, rotate exposed secrets, and review the session's full activity."
        confidence = 78
    elif "port_scan" in text or "port scan" in text or "recon" in text:
        severity, verdict = "Medium", "Suspicious"
        tactic, tech_id, tech_name = "Discovery", "T1046", "Network Service Discovery"
        summary = "A broad port sweep is reconnaissance; no compromise is evidenced yet, but targeting may follow."
        action = "Rate-limit or block the scanner, and watch the targeted hosts for follow-up exploitation."
        confidence = 80
    elif failed > 0 and ("mfa" in text or "expired token" in text):
        severity, verdict = "Low", "False Positive"
        tactic, tech_id, tech_name = "Credential Access", "T1110", "Brute Force"
        summary = "A small number of failures explained by an expired token, followed by successful MFA, matches normal user error."
        action = "No containment needed; close as benign and remind the user to refresh their token."
        confidence = 88
    elif "radar_" in text or "3d cyber radar" in text:
        # Event handed off from 3D Cyber Radar (src/radar_import.py): the
        # radar risk score arrives as the intel score, so severity follows it.
        severity = "Critical" if score >= 90 else "High" if score >= 60 else "Medium"
        verdict = "True Positive" if score >= 60 else "Suspicious"
        tactic, tech_id, tech_name = "Command and Control", "T1071", "Application Layer Protocol"
        summary = (
            f"3D Cyber Radar exported this connection with risk score {score}/100; "
            f"triage confirms a suspicious external session against {log.destination_host}."
        )
        action = "Block the source IP, identify the owning process on the host, and hunt for related sessions."
        confidence = 88 if score >= 60 else 70
    elif score >= 80:
        severity, verdict = "High", "True Positive"
        tactic, tech_id, tech_name = "Command and Control", "T1071", "Application Layer Protocol"
        summary = f"Source abuse score {score}/100 marks this as a known-bad actor interacting with {log.destination_host}."
        action = "Block the source IP and hunt for related sessions on the target host."
        confidence = 85
    elif score >= 40 or failed >= 5:
        severity, verdict = "Medium", "Suspicious"
        tactic, tech_id, tech_name = "Initial Access", "T1078", "Valid Accounts"
        summary = "Moderate abuse score and/or repeated failures warrant analyst review before closing."
        action = "Review the session context and confirm legitimacy with the account owner."
        confidence = 65
    else:
        severity, verdict = "Low", "False Positive"
        tactic, tech_id, tech_name = "Initial Access", "T1078", "Valid Accounts"
        summary = "No malicious indicators: clean source reputation and activity consistent with normal use."
        action = "Close as benign; keep the event for correlation history."
        confidence = 82

    context = correlation_context or ""
    if "REPEAT SOURCE IP" in context or "IMPOSSIBLE TRAVEL" in context:
        if verdict != "False Positive":
            severity = _escalate(severity)
        confidence = min(confidence + 5, 99)
        summary += " Correlation context escalates this alert (repeat source / geo anomaly)."

    return TriageResult(
        event_id=log.event_id,
        severity=severity,
        verdict=verdict,
        mitre_tactic=tactic,
        mitre_technique_id=tech_id,
        mitre_technique_name=tech_name,
        summary=f"[Demo heuristic — no LLM] {summary}",
        recommended_action=action,
        confidence_score=confidence,
    )
