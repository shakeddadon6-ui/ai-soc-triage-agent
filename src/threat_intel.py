import os
import requests
from src.ip_utils import is_documentation_ip, is_internal_ip, parse_ip
from src.models import ThreatIntelReport

def check_ip_reputation(ip_address: str) -> ThreatIntelReport:
    if parse_ip(ip_address) is None:
        return ThreatIntelReport(
            ip_address=ip_address,
            abuse_confidence_score=0,
            country_code="INVALID",
            isp="Invalid IP Address",
            total_reports=0
        )

    if is_internal_ip(ip_address):
        return ThreatIntelReport(
            ip_address=ip_address,
            abuse_confidence_score=0,
            country_code="INTERNAL",
            isp="Corporate Internal Network",
            total_reports=0
        )

    # Demo mode and RFC 5737 documentation IPs stay offline: never call AbuseIPDB.
    demo = os.getenv("SOC_DEMO_MODE", "").strip().lower() in ("1", "true", "yes", "on")
    api_key = None if (demo or is_documentation_ip(ip_address)) else os.getenv("ABUSEIPDB_API_KEY")
    if api_key:
        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": api_key, "Accept": "application/json"},
                params={"ipAddress": ip_address, "maxAgeInDays": "90"},
                timeout=8
            )
            response.raise_for_status()
            data = response.json()["data"]
            return ThreatIntelReport(
                ip_address=ip_address,
                abuse_confidence_score=data.get("abuseConfidenceScore", 0),
                country_code=data.get("countryCode", "UNKNOWN"),
                isp=data.get("isp", "Unknown ISP"),
                total_reports=data.get("totalReports", 0)
            )
        except Exception as e:
            print(f"[!] AbuseIPDB lookup failed for {ip_address}: {e}")

    mock_db = {
        "185.220.101.45": ThreatIntelReport(
            ip_address=ip_address,
            abuse_confidence_score=98,
            country_code="DE",
            isp="Tor Exit Node / Known Scanner",
            total_reports=412
        ),
        "82.166.120.14": ThreatIntelReport(
            ip_address=ip_address,
            abuse_confidence_score=0,
            country_code="IL",
            isp="Bezeq International",
            total_reports=0
        )
    }
    return mock_db.get(
        ip_address,
        ThreatIntelReport(
            ip_address=ip_address,
            abuse_confidence_score=15,
            country_code="UNKNOWN",
            isp="Unverified External ISP",
            total_reports=1
        )
    )
