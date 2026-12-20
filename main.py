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
from src.demo_data import get_demo_intel
from src.demo_triage import analyze_alert_demo, is_demo_mode
from src.triage_engine import analyze_alert
from src.database import init_db, is_event_processed, save_alert, update_alert_status

load_dotenv()

BLOCKLIST_PATH = Path("firewall_blocklist.txt")


def is_private_address(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return True


_DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


def _is_documentation_ip(ip_address: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_address)
    except ValueError:
        return False
    return any(ip_obj in net for net in _DOC_NETS)


def enforce_soar_block(ip_address: str, reason: str, simulate: bool = False) -> None:
    """Append to the local SOAR blocklist. Private/loopback is never blocked.

    RFC 5737 documentation addresses (the synthetic demo IPs) count as
    private to ipaddress, so in demo mode they are written as clearly
    marked simulated entries instead of being silently skipped.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_address)
    except ValueError:
        return
    if ip_address in ("0.0.0.0", "127.0.0.1") or ip_obj.is_loopback:
        return
    if any(ip_obj in net for net in _DOC_NETS):
        if not simulate:
            return
        reason = f"DEMO-SIMULATED {reason}"
    elif ip_obj.is_private:
        return
    existing = BLOCKLIST_PATH.read_text(encoding="utf-8") if BLOCKLIST_PATH.exists() else ""
    if ip_address not in existing:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with BLOCKLIST_PATH.open("a", encoding="utf-8") as f:
            f.write(f"{ip_address} | {ts} | {reason}\n")


def process_logs(logs: list[RawSecurityLog], demo: bool | None = None) -> int:
    """Triage logs. Without a Gemini key (or with SOC_DEMO_MODE=1) this runs
    the offline demo heuristic over fictional intel: no API keys, no network.
    """
    if demo is None:
        demo = is_demo_mode()
    if demo:
        print("[*] Demo mode: synthetic heuristic triage (no Gemini, no network).")

    init_db()
    processed_count = 0

    for log in logs:
        if is_event_processed(log.event_id):
            print(f"[=] Skipping {log.event_id} (already processed in DB).")
            continue

        print(f"--- Analyzing {log.event_id} ({log.event_type} from {log.source_ip}) ---")
        intel = get_demo_intel(log.source_ip) if demo else check_ip_reputation(log.source_ip)
        correlation = get_correlation_context(log, intel)
        print(f"    Threat Intel -> Abuse Score: {intel.abuse_confidence_score}/100 | Country: {intel.country_code}")
        print(f"    Correlation  -> {correlation}")

        result = analyze_alert_demo(log, intel, correlation) if demo else analyze_alert(log, intel, correlation)
        save_alert(log, intel, result)
        processed_count += 1

        blockable = not is_private_address(log.source_ip) or (
            demo and _is_documentation_ip(log.source_ip)
        )
        if result.verdict == "True Positive" and result.severity == "Critical" and blockable:
            enforce_soar_block(log.source_ip, f"{log.event_id} ({result.mitre_technique_id})", simulate=demo)
            update_alert_status(log.event_id, "Auto-Blocked (SOAR Policy)")
            print(f"    [SOAR] Auto-blocked {log.source_ip} -> firewall_blocklist.txt")

        print(f"    Verdict: {result.verdict} | Severity: {result.severity} | Confidence: {result.confidence_score}%")
        print(f"    MITRE ATT&CK: {result.mitre_technique_id} - {result.mitre_technique_name} ({result.mitre_tactic})\n")
        if not demo:
            time.sleep(1.5)  # stay under Gemini rate limits

    return processed_count


def run_pipeline():
    if is_demo_mode():
        from src.demo_data import get_demo_logs

        logs = get_demo_logs()
        print(f"[*] Loaded {len(logs)} synthetic demo events. Starting demo triage...\n")
        process_logs(logs, demo=True)
        return
    logs_path = Path("sample_data/security_logs.json")
    raw_items = json.loads(logs_path.read_text(encoding="utf-8"))
    logs = [RawSecurityLog(**item) for item in raw_items]
    print(f"[*] Loaded {len(logs)} security events. Starting AI Triage...\n")
    process_logs(logs)


if __name__ == "__main__":
    run_pipeline()