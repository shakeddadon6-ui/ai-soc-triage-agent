import ipaddress
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv
from src.models import RawSecurityLog
from src.threat_intel import check_ip_reputation
from src.correlation_engine import get_correlation_context
from src.triage_engine import analyze_alert
from src.database import init_db, is_event_processed, save_alert, update_alert_status

load_dotenv()

BLOCKLIST_PATH = Path("firewall_blocklist.txt")


def is_private_address(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return True


def enforce_soar_block(ip_address: str, reason: str) -> None:
    if is_private_address(ip_address) or ip_address in ("0.0.0.0", "127.0.0.1"):
        return
    existing = BLOCKLIST_PATH.read_text(encoding="utf-8") if BLOCKLIST_PATH.exists() else ""
    if ip_address not in existing:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with BLOCKLIST_PATH.open("a", encoding="utf-8") as f:
            f.write(f"{ip_address} | {ts} | {reason}\n")


def process_logs(logs: list[RawSecurityLog]) -> int:
    if not os.getenv("GEMINI_API_KEY"):
        raise RuntimeError("GEMINI_API_KEY is missing in .env")

    init_db()
    processed_count = 0

    for log in logs:
        if is_event_processed(log.event_id):
            print(f"[=] Skipping {log.event_id} (already processed in DB).")
            continue

        print(f"--- Analyzing {log.event_id} ({log.event_type} from {log.source_ip}) ---")
        intel = check_ip_reputation(log.source_ip)
        correlation = get_correlation_context(log, intel)
        print(f"    Threat Intel -> Abuse Score: {intel.abuse_confidence_score}/100 | Country: {intel.country_code}")
        print(f"    Correlation  -> {correlation}")

        result = analyze_alert(log, intel, correlation)
        save_alert(log, intel, result)
        processed_count += 1

        if result.verdict == "True Positive" and result.severity == "Critical" and not is_private_address(log.source_ip):
            enforce_soar_block(log.source_ip, f"{log.event_id} ({result.mitre_technique_id})")
            update_alert_status(log.event_id, "Auto-Blocked (SOAR Policy)")
            print(f"    [SOAR] Auto-blocked {log.source_ip} -> firewall_blocklist.txt")

        print(f"    Verdict: {result.verdict} | Severity: {result.severity} | Confidence: {result.confidence_score}%")
        print(f"    MITRE ATT&CK: {result.mitre_technique_id} - {result.mitre_technique_name} ({result.mitre_tactic})\n")
        time.sleep(1.5)

    return processed_count


def run_pipeline():
    logs_path = Path("sample_data/security_logs.json")
    raw_items = json.loads(logs_path.read_text(encoding="utf-8"))
    logs = [RawSecurityLog(**item) for item in raw_items]
    print(f"[*] Loaded {len(logs)} security events. Starting AI Triage...\n")
    process_logs(logs)


if __name__ == "__main__":
    run_pipeline()