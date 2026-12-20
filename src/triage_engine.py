import os
import time
from src.models import RawSecurityLog, ThreatIntelReport, TriageResult


def analyze_alert(
    log: RawSecurityLog,
    intel: ThreatIntelReport,
    correlation_context: str = "No correlated prior activity.",
) -> TriageResult:
    # Imported lazily so demo mode (and the test suite) runs without the
    # google-genai package or any API key installed.
    from google import genai
    from google.genai import types
    from google.genai.errors import APIError

    client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

    usage_type = getattr(intel, "usage_type", "Unknown")
    isp = getattr(intel, "isp", "Unknown")
    total_reports = getattr(intel, "total_reports", 0)

    prompt = f"""
You are an expert Tier-2 SOC Analyst. Analyze the following security alert enriched with Threat Intelligence and Historical Correlation Context.
Determine whether it is a True Positive or False Positive, assign a severity level, map it to the exact MITRE ATT&CK technique ID, name, and tactic, and provide a concise actionable response recommendation.

Note: If Historical Correlation Context indicates REPEAT SOURCE IP or IMPOSSIBLE TRAVEL / GEO ANOMALY, escalate severity and confidence accordingly.

--- RAW SECURITY LOG ---
Event ID: {log.event_id}
Timestamp: {log.timestamp}
Source IP: {log.source_ip}
Destination Host: {log.destination_host}
User: {log.user}
Event Type: {log.event_type}
Failed Attempts: {log.failed_attempts}
Raw Message: {log.raw_message}

--- THREAT INTELLIGENCE ENRICHMENT ---
Private/Internal IP: {intel.country_code == "INTERNAL"}
AbuseIPDB Confidence Score (0-100): {intel.abuse_confidence_score}
Total Abuse Reports: {total_reports}
Country Code: {intel.country_code}
ISP / Usage: {isp} ({usage_type})

--- HISTORICAL CORRELATION CONTEXT ---
{correlation_context}
"""

    for attempt in range(4):
        try:
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=TriageResult,
                    temperature=0.1,
                ),
            )
            return TriageResult.model_validate_json(response.text)
        except APIError as e:
            if e.code in (429, 503) and attempt < 3:
                wait_seconds = 5 * (attempt + 1)
                print(f"    [!] API busy (HTTP {e.code}), retrying in {wait_seconds}s...")
                time.sleep(wait_seconds)
            else:
                raise