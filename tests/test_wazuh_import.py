"""Wazuh alert import: the SIEM -> triage bridge (lab/REAL-RUN-2026-12-20)."""

import json

from src.wazuh_import import (
    parse_wazuh_alerts,
    severity_from_level,
    wazuh_alert_to_log,
)

# Mirrors the controlled brute-force run recorded in lab/REAL-RUN-2026-12-20.md:
# ten failed SSH logins (rule 5760, level 5) correlated into rule 5763 (level 10).
BRUTE_FORCE = {
    "timestamp": "2026-12-20T14:21:00.000+0200",
    "id": "1766234460.12345",
    "rule": {
        "id": "5763", "level": 10, "frequency": 10,
        "description": "sshd: brute force trying to get access to the system",
        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"],
                  "technique": ["Brute Force"]},
    },
    "agent": {"name": "wazuh.manager"},
    "data": {"srcip": "192.0.2.10", "dstuser": "root"},
    "full_log": "Failed password for root from 192.0.2.10 port 22 ssh2",
}
FAILED_LOGIN = {
    "timestamp": "2026-12-20T14:20:30.000+0200",
    "id": "1766234430.12300",
    "rule": {"id": "5760", "level": 5,
             "description": "sshd: authentication failed"},
    "agent": {"name": "wazuh.manager"},
    "data": {"srcip": "192.0.2.10", "dstuser": "root"},
    "full_log": "Failed password for root from 192.0.2.10 port 22 ssh2",
}


def test_brute_force_alert_maps_to_triage_log():
    rec = wazuh_alert_to_log(BRUTE_FORCE)
    log = rec["log"]
    assert log.source_ip == "192.0.2.10"
    assert log.user == "root"
    assert log.event_type == "WAZUH_RULE_5763"
    assert log.failed_attempts == 10
    assert rec["severity"] == "High"
    assert rec["mitre"]["ids"] == ["T1110"]
    assert "brute force" in log.raw_message


def test_severity_scale():
    assert severity_from_level(3) == "Low"
    assert severity_from_level(7) == "Medium"
    assert severity_from_level(10) == "High"
    assert severity_from_level(12) == "Critical"
    assert severity_from_level(15) == "Critical"


def test_parse_jsonl_sorts_worst_first_and_skips_garbage():
    text = "\n".join([
        json.dumps(FAILED_LOGIN), "not json at all", "",
        json.dumps(BRUTE_FORCE), "[1,2,3]",
    ])
    records = parse_wazuh_alerts(text)
    assert [r["rule_id"] for r in records] == ["5763", "5760"]


def test_parse_json_array_and_empty():
    assert len(parse_wazuh_alerts(json.dumps([FAILED_LOGIN]))) == 1
    assert parse_wazuh_alerts("") == []
    assert parse_wazuh_alerts("   ") == []


def test_untrusted_fields_are_sanitized():
    evil = dict(BRUTE_FORCE)
    evil["data"] = {"srcip": "999.999.1.1", "dstuser": "root\x00<script>"}
    evil["full_log"] = "x" * 5000
    rec = wazuh_alert_to_log(evil)
    assert rec["log"].source_ip == "0.0.0.0"
    assert "\x00" not in rec["log"].user
    assert len(rec["log"].raw_message) <= 500


def test_non_dict_rejected():
    try:
        wazuh_alert_to_log(["nope"])
        raise AssertionError("should have raised")
    except ValueError:
        pass
