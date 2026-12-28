"""Unit tests for core modules. No API keys or network required.

Run: python -m unittest discover -s tests -v
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import closing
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
        for ip in (
            "10.0.15.22",
            "192.168.1.10",
            "172.16.0.5",
            "172.31.255.1",
            "127.0.0.1",
            "169.254.10.20",
            "::1",
            "fd00::1",
            "fe80::1",
        ):
            with mock.patch("src.threat_intel.requests.get") as get:
                report = check_ip_reputation(ip)
            get.assert_not_called()
            self.assertEqual(report.country_code, "INTERNAL", ip)
            self.assertEqual(report.abuse_confidence_score, 0, ip)

    def test_invalid_ip_never_calls_network_or_reports_internal(self):
        env = {"ABUSEIPDB_API_KEY": "test-only"}
        for ip in ("10.foo", "999.1.1.1", "not-an-ip"):
            with mock.patch.dict(os.environ, env, clear=True), mock.patch(
                "src.threat_intel.requests.get"
            ) as get:
                report = check_ip_reputation(ip)
            get.assert_not_called()
            self.assertEqual(report.country_code, "INVALID", ip)

    def test_172_32_is_treated_as_public_not_internal(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            report = check_ip_reputation("172.32.0.1")
        self.assertEqual(report.country_code, "UNKNOWN")

    def test_documentation_ip_never_calls_abuseipdb(self):
        env = {"ABUSEIPDB_API_KEY": "test-only"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch(
            "src.threat_intel.requests.get"
        ) as get:
            report = check_ip_reputation("203.0.113.7")
        get.assert_not_called()
        self.assertEqual(report.country_code, "UNKNOWN")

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
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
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

    def test_correlation_ignores_an_empty_source_ip(self):
        """An event with no address must not correlate with every other such event."""
        database.save_alert(
            make_log(event_id="EVT-20", source_ip=""),
            make_intel(ip_address=""),
            make_result(event_id="EVT-20"),
        )
        new_log = make_log(event_id="EVT-21", source_ip="", user="")
        context = correlation_engine.get_correlation_context(new_log, make_intel(ip_address=""))
        self.assertNotIn("REPEAT SOURCE IP", context)
        self.assertIn("No correlated prior activity", context)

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

    def test_report_does_not_match_ip_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            blocklist.write_text("185.220.101.45 | 2026-12-14T02:15:00Z | EVT-1\n")
            prefix_row = self._row().copy()
            prefix_row["source_ip"] = "185.220.101.4"
            prefix_report = generate_incident_markdown(prefix_row, blocklist)
            exact_report = generate_incident_markdown(self._row(), blocklist)
        self.assertIn("Not currently listed", prefix_report)
        self.assertNotIn("ACTIVE BLOCK", prefix_report)
        self.assertIn("ACTIVE BLOCK", exact_report)


class SoarBlockTests(unittest.TestCase):
    def test_private_address_detection(self):
        for ip in (
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.2",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "10.foo",
            "999.1.1.1",
            "not-an-ip",
        ):
            self.assertTrue(soc_main.is_private_address(ip), ip)
        for ip in ("172.32.0.1", "185.220.101.45"):
            self.assertFalse(soc_main.is_private_address(ip), ip)

    def test_enforce_block_handles_172_32_ipv6_invalid_and_doc_ips(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            with mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist):
                for ip in (
                    "172.31.10.5",
                    "127.0.0.1",
                    "169.254.5.5",
                    "224.0.0.1",
                    "::1",
                    "fd00::1",
                    "fe80::1",
                    "10.foo",
                    "999.1.1.1",
                    "203.0.113.45",
                ):
                    self.assertFalse(
                        soc_main.enforce_soar_block(ip, "skip", simulate=False), ip
                    )
                self.assertFalse(blocklist.exists())
                self.assertTrue(
                    soc_main.enforce_soar_block("172.32.0.1", "EVT-PUB", simulate=False)
                )
                self.assertTrue(
                    soc_main.enforce_soar_block("203.0.113.45", "DEMO-1", simulate=True)
                )
            lines = blocklist.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertTrue(lines[0].startswith("172.32.0.1 |"))
            self.assertTrue(lines[1].startswith("203.0.113.45 |"))
            self.assertIn("DEMO-SIMULATED", lines[1])

    def test_demo_intel_uses_ipaddress_and_preserves_doc_ranges(self):
        from src.demo_data import get_demo_intel

        for ip in ("172.31.0.9", "127.0.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1"):
            self.assertEqual(get_demo_intel(ip).country_code, "INTERNAL", ip)
        for ip in ("10.foo", "999.1.1.1"):
            self.assertEqual(get_demo_intel(ip).country_code, "INVALID", ip)
        self.assertEqual(get_demo_intel("172.32.0.1").country_code, "UNKNOWN")
        self.assertEqual(get_demo_intel("203.0.113.45").abuse_confidence_score, 98)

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

    def test_a_reason_cannot_forge_a_second_blocklist_line(self):
        """Every splitlines() break must be neutralised, not only CR and LF."""
        breaks = ["\r", "\n", "\r\n", "\v", "\f", "\x1c", "\x1d", "\x1e",
                  "\x85", "\u2028", "\u2029"]
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            with mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist):
                for ch in breaks:
                    soc_main.enforce_soar_block(
                        "185.220.101.45", f"EVT-1{ch}198.51.100.99 | 2030-01-01 | injected")
            written = blocklist.read_text(encoding="utf-8").splitlines() if blocklist.exists() else []
            self.assertLessEqual(len(written), 1, "a break character must not create a line")
            self.assertFalse(any(line.startswith("198.51.100.99 |") for line in written))

    def test_a_crafted_reason_does_not_create_a_line_for_another_address(self):
        """The dedup check matches on a line prefix, so a forged line would
        make that address look already blocked and suppress its own block."""
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            with mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist):
                soc_main.enforce_soar_block("185.220.101.45", "EVT\u2028198.51.100.99 | x")
            written = blocklist.read_text(encoding="utf-8").splitlines() if blocklist.exists() else []
            self.assertFalse(
                any(line.startswith("198.51.100.99 |") for line in written),
                "a crafted reason must not produce a line for another address",
            )
            self.assertLessEqual(len(written), 1)

    def test_a_reason_is_flattened_and_capped(self):
        self.assertEqual(soc_main._sanitize_reason("a\u202eb"), "a b")
        self.assertNotIn("|", soc_main._sanitize_reason("x | y"))
        self.assertLessEqual(len(soc_main._sanitize_reason("z" * 900)), 500)

    def test_an_entry_appended_to_a_file_without_a_trailing_newline_stays_its_own_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            blocklist.write_text("1.1.1.1 | 2026-01-01T00:00:00Z | first", encoding="utf-8")
            with mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist):
                soc_main.enforce_soar_block("185.220.101.45", "EVT-1")
            written = blocklist.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(written), 2)
            self.assertTrue(written[1].startswith("185.220.101.45 |"))

    def test_enforce_and_remove_treat_prefix_colliding_ips_as_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            with mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist):
                soc_main.enforce_soar_block("185.220.101.45", "EVT-1 (T1110)")
                soc_main.enforce_soar_block("185.220.101.4", "EVT-2 (T1110)")
                soc_main.enforce_soar_block("185.220.101.45", "EVT-1-DUP (T1110)")
                lines_after_add = blocklist.read_text(encoding="utf-8").splitlines()
                soc_main.remove_soar_block("185.220.101.4")
                lines_after_remove = blocklist.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines_after_add), 2)
        self.assertTrue(lines_after_add[0].startswith("185.220.101.45 |"))
        self.assertTrue(lines_after_add[1].startswith("185.220.101.4 |"))
        self.assertEqual(len(lines_after_remove), 1)
        self.assertTrue(lines_after_remove[0].startswith("185.220.101.45 |"))


class ManualContainmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "soc_alerts.db"
        self.blocklist = Path(self.tmp.name) / "firewall_blocklist.txt"
        self.ledger = Path(self.tmp.name) / "audit_ledger.jsonl"
        for patcher in (
            mock.patch.object(database, "DB_PATH", self.db_path),
            mock.patch.object(soc_main, "BLOCKLIST_PATH", self.blocklist),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        database.init_db()

    def _seed(self, event_id: str, ip: str):
        database.save_alert(
            make_log(event_id=event_id, source_ip=ip),
            make_intel(ip_address=ip),
            make_result(event_id=event_id),
        )

    def _status(self, event_id: str) -> str:
        import sqlite3
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            return conn.execute(
                "SELECT status FROM analyzed_alerts WHERE event_id = ?", (event_id,)
            ).fetchone()[0]

    def test_manual_block_respects_approval_gate_pending(self):
        self._seed("EVT-GATE", "185.220.101.45")
        env = {
            "SOC_REQUIRE_APPROVAL": "1",
            "SOC_AUDIT_HMAC_KEY": "unit-test-only-hmac-key-0123456789abcdef",
            "SOC_AUDIT_LEDGER_PATH": str(self.ledger),
        }
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            soc_main.sys.stdin, "isatty", return_value=True
        ), mock.patch("builtins.input", side_effect=AssertionError("must not prompt")):
            contained, status = soc_main.manual_containment(
                "EVT-GATE", "185.220.101.45", simulate=False
            )
        self.assertFalse(contained)
        self.assertEqual(status, "Pending Human Approval (SOAR Gate)")
        self.assertEqual(self._status("EVT-GATE"), "Pending Human Approval (SOAR Gate)")
        self.assertFalse(self.blocklist.exists())
        self.assertTrue(self.ledger.exists())

    def test_manual_block_respects_approval_gate_fail_closed_without_key(self):
        self._seed("EVT-NOKEY", "185.220.101.45")
        env = {"SOC_REQUIRE_APPROVAL": "1"}
        with mock.patch.dict(os.environ, env, clear=True):
            contained, status = soc_main.manual_containment(
                "EVT-NOKEY", "185.220.101.45", simulate=False
            )
        self.assertFalse(contained)
        self.assertEqual(status, "Containment Refused (no audit key)")
        self.assertEqual(self._status("EVT-NOKEY"), "Containment Refused (no audit key)")
        self.assertFalse(self.blocklist.exists())

    def test_manual_block_skipped_for_private_invalid_and_non_demo_doc_ip(self):
        cases = (
            ("EVT-PRIV", "172.31.5.5"),
            ("EVT-INV", "10.foo"),
            ("EVT-DOC", "203.0.113.45"),
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            for event_id, ip in cases:
                self._seed(event_id, ip)
                contained, status = soc_main.manual_containment(
                    event_id, ip, simulate=False
                )
                self.assertFalse(contained, ip)
                self.assertNotIn("Contained", status, ip)
                self.assertEqual(self._status(event_id), "Open", ip)
        self.assertFalse(self.blocklist.exists())

    def test_manual_block_marks_contained_when_applied(self):
        self._seed("EVT-OK", "185.220.101.45")
        with mock.patch.dict(os.environ, {}, clear=True):
            contained, status = soc_main.manual_containment(
                "EVT-OK", "185.220.101.45", simulate=False
            )
        self.assertTrue(contained)
        self.assertEqual(status, "Contained - IP Blocked")
        self.assertEqual(self._status("EVT-OK"), "Contained - IP Blocked")
        self.assertTrue(
            self.blocklist.read_text(encoding="utf-8").startswith("185.220.101.45 |")
        )


if __name__ == "__main__":
    unittest.main()
