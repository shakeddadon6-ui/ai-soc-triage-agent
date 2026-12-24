"""Purple-team attack simulator: scripted synthetic scenarios vs. triage.

Each scenario is a short kill-chain of fictional steps (RFC 5737 / private
IPs only, no real payloads, nothing is executed). ``simulate`` feeds every
step through an injected triage callable and reports which steps were
detected (verdict ``True Positive``/``Suspicious``), which were missed, and
the resulting detection coverage — including honest gaps, e.g. a quiet
valid-account login that no heuristic should claim to catch.

The static demo mirrors these scenarios client-side; this module is the
testable source of truth. Pure standard library, offline.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping
from typing import Any

POSITIVE_VERDICTS = frozenset({"True Positive", "Suspicious"})

SCENARIOS: dict[str, dict[str, Any]] = {
    "credential-stuffing-to-ransomware": {
        "name": "Credential stuffing → ransomware staging",
        "description": (
            "External brute force against SSH, encoded PowerShell loader on "
            "the compromised host, then shadow-copy deletion before encryption."
        ),
        "steps": [
            {
                "name": "SSH brute force from known-bad source",
                "tactic": "Credential Access",
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "abuse_score": 97,
                "log": {
                    "event_id": "PT-A1", "timestamp": "2026-01-06T01:12:00Z",
                    "source_ip": "203.0.113.77", "destination_host": "demo-web-01",
                    "user": "root", "event_type": "SSH_AUTH_FAILURE",
                    "raw_message": "Failed password for root (58 attempts in 2 minutes)",
                    "failed_attempts": 58,
                },
            },
            {
                "name": "Encoded hidden PowerShell loader",
                "tactic": "Execution",
                "technique_id": "T1059.001",
                "technique_name": "PowerShell",
                "abuse_score": 0,
                "log": {
                    "event_id": "PT-A2", "timestamp": "2026-01-06T01:19:00Z",
                    "source_ip": "10.10.15.22", "destination_host": "demo-web-01",
                    "user": "svc_backup", "event_type": "PROCESS_CREATION",
                    "raw_message": "powershell.exe -NoP -W Hidden -Enc <redacted>",
                    "failed_attempts": 0,
                },
            },
            {
                "name": "Shadow-copy deletion (ransomware staging)",
                "tactic": "Impact",
                "technique_id": "T1490",
                "technique_name": "Inhibit System Recovery",
                "abuse_score": 0,
                "log": {
                    "event_id": "PT-A3", "timestamp": "2026-01-06T01:26:00Z",
                    "source_ip": "10.10.15.22", "destination_host": "demo-web-01",
                    "user": "svc_backup", "event_type": "PROCESS_CREATION",
                    "raw_message": "vssadmin delete shadow copy storage; ransom note staged",
                    "failed_attempts": 0,
                },
            },
        ],
    },
    "dns-exfiltration": {
        "name": "Recon → DNS tunneling exfiltration",
        "description": (
            "Port sweep of the perimeter, then high-volume TXT queries "
            "tunneling data out through DNS."
        ),
        "steps": [
            {
                "name": "Perimeter port sweep",
                "tactic": "Discovery",
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery",
                "abuse_score": 64,
                "log": {
                    "event_id": "PT-B1", "timestamp": "2026-01-06T09:02:00Z",
                    "source_ip": "192.0.2.88", "destination_host": "demo-edge-01",
                    "user": "unknown", "event_type": "PORT_SCAN",
                    "raw_message": "Sequential connection attempts to 214 ports (recon sweep)",
                    "failed_attempts": 0,
                },
            },
            {
                "name": "DNS TXT tunneling",
                "tactic": "Command and Control",
                "technique_id": "T1071.004",
                "technique_name": "DNS",
                "abuse_score": 0,
                "log": {
                    "event_id": "PT-B2", "timestamp": "2026-01-06T09:41:00Z",
                    "source_ip": "10.10.20.7", "destination_host": "demo-ws-114",
                    "user": "carol.demo", "event_type": "DNS_TUNNELING_SUSPECT",
                    "raw_message": "1,842 TXT-record queries to a single rare domain in 10 minutes",
                    "failed_attempts": 0,
                },
            },
            {
                "name": "Quiet valid-account VPN login (known gap)",
                "tactic": "Initial Access",
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "abuse_score": 5,
                "log": {
                    "event_id": "PT-B3", "timestamp": "2026-01-06T10:05:00Z",
                    "source_ip": "198.51.100.23", "destination_host": "demo-vpn-gw",
                    "user": "carol.demo", "event_type": "VPN_AUTH_SUCCESS",
                    "raw_message": "Successful VPN login with MFA",
                    "failed_attempts": 0,
                },
            },
        ],
    },
    "privileged-account-abuse": {
        "name": "Privileged account abuse",
        "description": (
            "Repeated failures against the vault, then a privileged read of "
            "many secrets from a source with an elevated abuse score."
        ),
        "steps": [
            {
                "name": "Repeated vault authentication failures",
                "tactic": "Credential Access",
                "technique_id": "T1110",
                "technique_name": "Brute Force",
                "abuse_score": 55,
                "log": {
                    "event_id": "PT-C1", "timestamp": "2026-01-06T13:10:00Z",
                    "source_ip": "192.0.2.201", "destination_host": "demo-vault-01",
                    "user": "dave.demo", "event_type": "VAULT_AUTH_FAILURE",
                    "raw_message": "Authentication failure repeated 14 times",
                    "failed_attempts": 14,
                },
            },
            {
                "name": "Privileged vault read outside normal pattern",
                "tactic": "Persistence",
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "abuse_score": 41,
                "log": {
                    "event_id": "PT-C2", "timestamp": "2026-01-06T13:37:00Z",
                    "source_ip": "192.0.2.201", "destination_host": "demo-vault-01",
                    "user": "dave.demo", "event_type": "PRIVILEGED_ACCESS",
                    "raw_message": "Privileged vault read of 38 secrets outside the normal access pattern",
                    "failed_attempts": 0,
                },
            },
        ],
    },
}


def list_scenarios() -> list[dict[str, str]]:
    return [
        {"id": scenario_id, "name": s["name"], "description": s["description"]}
        for scenario_id, s in SCENARIOS.items()
    ]


def _verdict_of(prediction: Any) -> str:
    if isinstance(prediction, str):
        return prediction
    if isinstance(prediction, Mapping):
        raw = prediction.get("verdict")
        return "" if raw is None else str(raw)
    raw = getattr(prediction, "verdict", None)
    return "" if raw is None else str(raw)


def simulate(
    scenario_id: str,
    triage: Callable[[Mapping[str, Any]], Any],
) -> dict[str, Any]:
    """Run one scenario through ``triage`` and report detection coverage.

    ``triage`` receives a copy of each step dict (with ``log`` and
    ``abuse_score``) and returns a verdict string or an object/dict with a
    ``verdict``.
    """
    if not isinstance(scenario_id, str) or scenario_id not in SCENARIOS:
        raise ValueError(
            f"unknown scenario {scenario_id!r}; known: {sorted(SCENARIOS)}"
        )
    scenario = SCENARIOS[scenario_id]
    steps: list[dict[str, Any]] = []
    for step in scenario["steps"]:
        verdict = _verdict_of(triage(copy.deepcopy(step)))
        detected = verdict in POSITIVE_VERDICTS
        steps.append(
            {
                "name": step["name"],
                "tactic": step["tactic"],
                "technique_id": step["technique_id"],
                "technique_name": step["technique_name"],
                "verdict": verdict,
                "detected": detected,
            }
        )
    detected_count = sum(1 for s in steps if s["detected"])
    return {
        "scenario_id": scenario_id,
        "name": scenario["name"],
        "steps": steps,
        "detected": detected_count,
        "total_steps": len(steps),
        "coverage": detected_count / len(steps) if steps else 0.0,
        "gaps": [s["name"] for s in steps if not s["detected"]],
    }
