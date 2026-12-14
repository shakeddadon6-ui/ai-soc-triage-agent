import json
import os
import time
from pathlib import Path
from dotenv import load_dotenv
from src.models import RawSecurityLog
from src.threat_intel import check_ip_reputation
from src.triage_engine import analyze_alert
from src.database import init_db, is_event_processed, save_alert

load_dotenv()

def run_pipeline():
    if not os.getenv("GEMINI_API_KEY"):
        print("[!] Error: GEMINI_API_KEY is missing in .env")
        return

    init_db()
    logs_path = Path("sample_data/security_logs.json")
    raw_items = json.loads(logs_path.read_text(encoding="utf-8"))

    print(f"[*] Loaded {len(raw_items)} security events. Starting AI Triage...\n")

    for item in raw_items:
        log = RawSecurityLog(**item)
        if is_event_processed(log.event_id):
            print(f"[=] Skipping {log.event_id} (already processed in DB).")
            continue

        print(f"--- Analyzing {log.event_id} ({log.event_type} from {log.source_ip}) ---")
        intel = check_ip_reputation(log.source_ip)
        print(f"    Threat Intel -> Abuse Score: {intel.abuse_confidence_score}/100 | Country: {intel.country_code}")

        result = analyze_alert(log, intel)
        save_alert(log, intel, result)

        print(f"    Verdict: {result.verdict} | Severity: {result.severity} | Confidence: {result.confidence_score}%")
        print(f"    MITRE ATT&CK: {result.mitre_technique_id} - {result.mitre_technique_name} ({result.mitre_tactic})")
        print(f"    Saved to SQLite DB.\n")
        time.sleep(1.5)

if __name__ == "__main__":
    run_pipeline()