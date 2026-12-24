"""Synthetic demo dataset — safe to publish and run anywhere.

Every event here is invented for demonstration. External addresses come from
the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), which are reserved and never routed on the public internet,
so no real host, network, or person is represented. Threat-intel values are
likewise fictional and served from memory: demo mode makes no network calls
and needs no API keys.
"""

from typing import Any

from src.ip_utils import is_internal_ip, parse_ip
from src.models import RawSecurityLog, ThreatIntelReport

DEMO_LOGS: list[dict[str, Any]] = [
    {
        "event_id": "DEMO-1001",
        "timestamp": "2026-01-05T02:14:09Z",
        "source_ip": "203.0.113.45",
        "destination_host": "demo-web-01",
        "user": "root",
        "event_type": "SSH_AUTH_FAILURE",
        "raw_message": "Failed password for root from 203.0.113.45 port 54122 ssh2 (47 attempts in 2 minutes)",
        "failed_attempts": 47,
    },
    {
        "event_id": "DEMO-1002",
        "timestamp": "2026-01-05T03:05:41Z",
        "source_ip": "10.10.15.22",
        "destination_host": "demo-win-srv-02",
        "user": "svc_backup",
        "event_type": "PROCESS_CREATION",
        "raw_message": "powershell.exe -NoP -NonI -W Hidden -Enc <base64 payload redacted in demo>",
        "failed_attempts": 0,
    },
    {
        "event_id": "DEMO-1003",
        "timestamp": "2026-01-05T08:31:12Z",
        "source_ip": "198.51.100.14",
        "destination_host": "demo-vpn-gw",
        "user": "alice.demo",
        "event_type": "VPN_AUTH_FAILURE",
        "raw_message": "VPN login failed twice due to expired token, followed immediately by successful MFA login",
        "failed_attempts": 2,
    },
    {
        "event_id": "DEMO-1004",
        "timestamp": "2026-01-05T09:12:03Z",
        "source_ip": "203.0.113.45",
        "destination_host": "demo-db-01",
        "user": "root",
        "event_type": "SSH_AUTH_FAILURE",
        "raw_message": "Failed password for root from 203.0.113.45 port 51008 ssh2 (31 attempts in 2 minutes)",
        "failed_attempts": 31,
    },
    {
        "event_id": "DEMO-1005",
        "timestamp": "2026-01-05T10:44:27Z",
        "source_ip": "192.0.2.88",
        "destination_host": "demo-file-01",
        "user": "bob.demo",
        "event_type": "PORT_SCAN",
        "raw_message": "Sequential connection attempts to 214 ports in 40 seconds (recon sweep)",
        "failed_attempts": 0,
    },
    {
        "event_id": "DEMO-1006",
        "timestamp": "2026-01-05T11:20:55Z",
        "source_ip": "10.10.20.7",
        "destination_host": "demo-ws-114",
        "user": "carol.demo",
        "event_type": "DNS_TUNNELING_SUSPECT",
        "raw_message": "1,842 TXT-record queries to a single rare domain in 10 minutes (possible DNS tunneling / exfiltration)",
        "failed_attempts": 0,
    },
    {
        "event_id": "DEMO-1007",
        "timestamp": "2026-01-05T12:02:18Z",
        "source_ip": "198.51.100.14",
        "destination_host": "demo-vpn-gw",
        "user": "alice.demo",
        "event_type": "VPN_AUTH_SUCCESS",
        "raw_message": "Successful VPN login with MFA from the user's usual network",
        "failed_attempts": 0,
    },
    {
        "event_id": "DEMO-1008",
        "timestamp": "2026-01-05T13:37:49Z",
        "source_ip": "192.0.2.201",
        "destination_host": "demo-vault-01",
        "user": "dave.demo",
        "event_type": "PRIVILEGED_ACCESS",
        "raw_message": "Privileged vault read of 38 secrets outside the user's normal access pattern",
        "failed_attempts": 0,
    },
]

# Fictional intel for the synthetic addresses above. Country codes are part of
# the scenario, not a lookup result.
_DEMO_INTEL: dict[str, dict[str, Any]] = {
    "203.0.113.45": {
        "abuse_confidence_score": 98,
        "country_code": "DE",
        "isp": "Demo Tor Exit Node / Known Scanner (synthetic)",
        "total_reports": 412,
    },
    "198.51.100.14": {
        "abuse_confidence_score": 0,
        "country_code": "IL",
        "isp": "Demo Residential ISP (synthetic)",
        "total_reports": 0,
    },
    "192.0.2.88": {
        "abuse_confidence_score": 64,
        "country_code": "NL",
        "isp": "Demo Bulletproof Hosting (synthetic)",
        "total_reports": 57,
    },
    "192.0.2.201": {
        "abuse_confidence_score": 41,
        "country_code": "RU",
        "isp": "Demo Unverified External ISP (synthetic)",
        "total_reports": 9,
    },
}


def get_demo_logs() -> list[RawSecurityLog]:
    """Return fresh copies of the synthetic demo events."""
    return [RawSecurityLog(**item) for item in DEMO_LOGS]


def get_demo_intel(ip_address: str) -> ThreatIntelReport:
    """Offline, fictional threat intel for demo mode (no network, no keys)."""
    parsed = parse_ip(ip_address)
    if parsed is None:
        display_ip = "" if ip_address is None else str(ip_address)
        return ThreatIntelReport(
            ip_address=display_ip,
            abuse_confidence_score=0,
            country_code="INVALID",
            isp="Invalid IP Address (synthetic)",
            total_reports=0,
        )
    if is_internal_ip(ip_address):
        return ThreatIntelReport(
            ip_address=ip_address,
            abuse_confidence_score=0,
            country_code="INTERNAL",
            isp="Demo Internal Network (synthetic)",
            total_reports=0,
        )
    known = _DEMO_INTEL.get(str(parsed))
    if known is not None:
        return ThreatIntelReport(ip_address=ip_address, **known)
    return ThreatIntelReport(
        ip_address=ip_address,
        abuse_confidence_score=15,
        country_code="UNKNOWN",
        isp="Demo Unverified External ISP (synthetic)",
        total_reports=1,
    )
