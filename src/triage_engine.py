import os
import time
from google import genai
from google.genai import types
from google.genai.errors import ServerError, ClientError
from src.models import RawSecurityLog, ThreatIntelReport, TriageResult

SYSTEM_PROMPT = """
You are a Senior Tier-2 SOC Analyst specializing in alert triage, threat intelligence correlation, and MITRE ATT&CK mapping.
Analyze the incoming security log and threat intelligence report.
Guidelines:
1. Distinguish carefully between real attacks (True Positive) and benign user mistakes or authorized admin activity (False Positive).
2. Map suspicious or malicious events to the most accurate MITRE ATT&CK Tactic and Technique ID. If benign, use 'None' for tactic/technique.
3. Pay special attention to encoded PowerShell commands, high-volume brute force from known malicious IPs, and lateral movement indicators.
4. Keep summaries and recommended actions sharp, technical, and directly usable by an incident responder.
"""

def analyze_alert(log: RawSecurityLog, intel: ThreatIntelReport, max_retries: int = 3) -> TriageResult:
    client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

    prompt = f"""
    === SECURITY LOG ===
    {log.model_dump_json(indent=2)}

    === THREAT INTELLIGENCE ===
    {intel.model_dump_json(indent=2)}
    """

    for attempt in range(1, max_retries + 1):
        try:
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_PROMPT,
                    response_mime_type="application/json",
                    response_schema=TriageResult,
                    temperature=0.1,
                ),
            )
            return TriageResult.model_validate_json(response.text)
        except (ServerError, ClientError) as e:
            if attempt == max_retries:
                raise
            wait_seconds = attempt * 4
            print(f"    [!] API busy (attempt {attempt}/{max_retries}), retrying in {wait_seconds}s...")
            time.sleep(wait_seconds)