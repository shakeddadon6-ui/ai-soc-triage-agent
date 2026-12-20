"""Unit tests for core modules. No API keys or network required.

Run: python -m unittest discover -s tests -v
"""

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pandas as pd
from pydantic import ValidationError

import main as soc_main
from src import correlation_engine, database
from src.log_parser import parse_uploaded_file
from src.models import RawSecurityLog, ThreatIntelReport, TriageResult
from src.report_generator import generate_incident_markdown
from src.threat_intel import check_ip_reputation


def make_log(**overrides):
    data = dict(
        event_id="EVT-1",
        timestamp="2026-12-14T02:14:09Z",
        source_ip="185.220.101.45",
        destination_host="prod-linux-web-01",
        user="root",
        event_type="SSH_AUTH_FAILURE",
        raw_message="Failed password for root",
        failed_attempts=47,
    )
    data.update(overrides)
    return RawSecurityLog(**data)


def make_intel(**overrides):
    data = dict(
        ip_address="185.220.101.45",
        abuse_confidence_score=98,
        country_code="DE",
        isp="Tor Exit Node / Known Scanner",
        total_reports=412,
    )
    data.update(overrides)
    return ThreatIntelReport(**data)


def make_result(**overrides):
    data = dict(
        event_id="EVT-1",
        severity="Critical",
        verdict="True Positive",
        mitre_tactic="Credential Access",
        mitre_technique_id="T1110",
        mitre_technique_name="Brute Force",
        summary="SSH brute force from a known scanner.",
        recommended_action="Block the source IP.",
        confidence_score=95,
    )
    data.update(overrides)
    return TriageResult(**data)


class ModelTests(unittest.TestCase):
    def test_raw_log_defaults_failed_attempts(self):
        log = make_log()
        del log.failed_attempts
        log = RawSecurityLog(
            event_id="E", timestamp="t", source_ip="1.2.3.4",
            destination_host="h", user="u", event_type="X", raw_message="m",
        )
        self.assertEqual(log.failed_attempts, 0)

    def test_intel_score_bounds(self):
        with self.assertRaises(ValidationError):
            make_intel(abuse_confidence_score=101)
        with self.assertRaises(ValidationError):
            make_intel(abuse_confidence_score=-1)

    def test_triage_result_literals_and_bounds(self):
        with self.assertRaises(ValidationError):
            make_result(severity="Severe")
        with self.assertRaises(ValidationError):
            make_result(verdict="Maybe")
        with self.assertRaises(ValidationError):
            make_result(confidence_score=1000)


class ThreatIntelTests(unittest.TestCase):
    def test_internal_ip_short_circuits(self):
        for ip in ("10.0.15.22", "192.168.1.10", "172.16.0.5"):
            report = check_ip_reputation(ip)
            self.assertEqual(report.country_code, "INTERNAL")
            self.assertEqual(report.abuse_confidence_score, 0)

    def test_mock_fallback_without_api_key(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            known_bad = check_ip_reputation("185.220.101.45")
            known_good = check_ip_reputation("82.166.120.14")
            unknown = check_ip_reputation("203.0.113.7")
        self.assertEqual(known_bad.abuse_confidence_score, 98)
        self.assertEqual(known_good.abuse_confidence_score, 0)
        self.assertEqual(unknown.country_code, "UNKNOWN")


class DatabaseAndCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "soc_alerts.db"
        self.patchers = [
            mock.patch.object(database, "DB_PATH", self.db_path),
            mock.patch.object(correlation_engine, "DB_PATH", self.db_path),
        ]
        for p in self.patchers:
            p.start()
        database.init_db()

    def tearDown(self):
        for p in self.patchers:
            p.stop()
        self.tmp.cleanup()

    def test_save_skip_and_status_update(self):
        self.assertFalse(database.is_event_processed("EVT-1"))
        database.save_alert(make_log(), make_intel(), make_result())
        self.assertTrue(database.is_event_processed("EVT-1"))
        database.update_alert_status("EVT-1", "Auto-Blocked (SOAR Policy)")
        import sqlite3
        with sqlite3.connect(self.db_path) as conn:
            status = conn.execute(
                "SELECT status FROM analyzed_alerts WHERE event_id='EVT-1'"
            ).fetchone()[0]
        self.assertEqual(status, "Auto-Blocked (SOAR Policy)")

    def test_correlation_repeat_ip(self):
        database.save_alert(make_log(), make_intel(), make_result())
        new_log = make_log(event_id="EVT-2", destination_host="vault-prod-01")
        context = correlation_engine.get_correlation_context(new_log, make_intel())
        self.assertIn("REPEAT SOURCE IP", context)
        self.assertIn("1 confirmed True Positives", context)

    def test_correlation_impossible_travel(self):
        database.save_alert(
            make_log(event_id="EVT-9", source_ip="82.166.120.14", user="danny.k"),
            make_intel(ip_address="82.166.120.14", abuse_confidence_score=0,
                       country_code="IL", isp="Bezeq International", total_reports=0),
            make_result(event_id="EVT-9", severity="Low", verdict="False Positive"),
        )
        new_log = make_log(event_id="EVT-10", source_ip="91.240.118.172", user="danny.k")
        intel = make_intel(ip_address="91.240.118.172", country_code="RU")
        context = correlation_engine.get_correlation_context(new_log, intel)
        self.assertIn("IMPOSSIBLE TRAVEL", context)

    def test_correlation_no_history(self):
        context = correlation_engine.get_correlation_context(make_log(), make_intel())
        self.assertIn("No correlated prior activity", context)


class FakeUpload(io.BytesIO):
    def __init__(self, name, payload: bytes):
        super().__init__(payload)
        self.name = name


class LogParserTests(unittest.TestCase):
    def test_parse_json_with_aliases_and_defaults(self):
        payload = json.dumps([{
            "src_ip": "203.0.113.9", "host": "srv-1", "username": "alice",
            "type": "LOGIN_FAILURE", "message": "bad password",
            "failed_attempts": "3",
        }]).encode()
        logs = parse_uploaded_file(FakeUpload("logs.json", payload))
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0].source_ip, "203.0.113.9")
        self.assertEqual(logs[0].destination_host, "srv-1")
        self.assertEqual(logs[0].user, "alice")
        self.assertEqual(logs[0].failed_attempts, 3)
        self.assertTrue(logs[0].event_id.startswith("UPL-"))

    def test_parse_single_json_object(self):
        payload = json.dumps({"event_id": "EVT-X", "source_ip": "198.51.100.2"}).encode()
        logs = parse_uploaded_file(FakeUpload("one.json", payload))
        self.assertEqual([log.event_id for log in logs], ["EVT-X"])

    def test_parse_csv(self):
        csv_text = (
            "event_id,timestamp,source_ip,destination_host,user,event_type,raw_message,failed_attempts\n"
            "CORR-1,2026-12-14T11:15:00Z,91.240.118.172,vault-prod-01,danny.k,PRIVILEGED_ACCESS,Vault dump,0\n"
        )
        logs = parse_uploaded_file(FakeUpload("logs.csv", csv_text.encode()))
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0].event_id, "CORR-1")
        self.assertEqual(logs[0].user, "danny.k")

    def test_unsupported_format_rejected(self):
        with self.assertRaises(ValueError):
            parse_uploaded_file(FakeUpload("logs.txt", b"hello"))

    def test_malformed_json_shapes_rejected_cleanly(self):
        for payload in (b"[1, 2, 3]", b'"hello"', b"42", b"null"):
            with self.assertRaises(ValueError):
                parse_uploaded_file(FakeUpload("logs.json", payload))


class ReportGeneratorTests(unittest.TestCase):
    def _row(self):
        return pd.Series({
            "event_id": "EVT-1", "status": "Open", "verdict": "True Positive",
            "severity": "Critical", "confidence_score": 95,
            "mitre_technique_id": "T1110", "mitre_technique_name": "Brute Force",
            "mitre_tactic": "Credential Access", "summary": "SSH brute force.",
            "timestamp": "2026-12-14T02:14:09Z", "source_ip": "185.220.101.45",
            "country_code": "DE", "abuse_score": 98,
            "destination_host": "prod-linux-web-01", "user": "root",
            "recommended_action": "Block the source IP.",
        })

    def test_report_marks_active_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            blocklist.write_text("185.220.101.45 | 2026-12-14T02:15:00Z | EVT-1\n")
            report = generate_incident_markdown(self._row(), blocklist)
        self.assertIn("ACTIVE BLOCK", report)
        self.assertIn("T1110", report)
        self.assertIn("EVT-1", report)

    def test_report_without_blocklist(self):
        report = generate_incident_markdown(
            self._row(), Path("/nonexistent/firewall_blocklist.txt"))
        self.assertIn("Not currently listed", report)


class SoarBlockTests(unittest.TestCase):
    def test_private_address_detection(self):
        self.assertTrue(soc_main.is_private_address("10.0.0.1"))
        self.assertTrue(soc_main.is_private_address("192.168.1.1"))
        self.assertTrue(soc_main.is_private_address("not-an-ip"))
        self.assertFalse(soc_main.is_private_address("185.220.101.45"))

    def test_enforce_block_skips_private_and_dedupes_public(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            with mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist):
                soc_main.enforce_soar_block("10.0.0.1", "internal")
                soc_main.enforce_soar_block("127.0.0.1", "loopback")
                self.assertFalse(blocklist.exists())
                soc_main.enforce_soar_block("185.220.101.45", "EVT-1 (T1110)")
                soc_main.enforce_soar_block("185.220.101.45", "EVT-1 (T1110)")
            lines = blocklist.read_text().strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("185.220.101.45", lines[0])


if __name__ == "__main__":
    unittest.main()
