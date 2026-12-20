"""Demo-mode tests: synthetic data, offline heuristic, no keys, no network.

Run: python -m unittest discover -s tests -v
"""

import ipaddress
import os
import tempfile
from contextlib import ExitStack
import unittest
from pathlib import Path
from unittest import mock

import main as soc_main
from src import correlation_engine, database
from src.demo_data import get_demo_intel, get_demo_logs
from src.demo_triage import analyze_alert_demo, is_demo_mode
from src.threat_intel import check_ip_reputation


class DemoModeFlagTests(unittest.TestCase):
    def test_demo_when_no_gemini_key(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertTrue(is_demo_mode())

    def test_explicit_flag_wins_over_key(self):
        env = {"SOC_DEMO_MODE": "1", "GEMINI_API_KEY": "test-only"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertTrue(is_demo_mode())

    def test_live_when_key_present_and_flag_unset(self):
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "test-only"}, clear=True):
            self.assertFalse(is_demo_mode())


class DemoDataSafetyTests(unittest.TestCase):
    def test_external_demo_ips_are_documentation_ranges(self):
        doc_nets = [
            ipaddress.ip_network(n)
            for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
        ]
        for log in get_demo_logs():
            ip = ipaddress.ip_address(log.source_ip)
            self.assertTrue(
                ip.is_private or any(ip in net for net in doc_nets),
                f"{log.event_id} uses non-synthetic IP {log.source_ip}",
            )

    def test_demo_intel_is_offline_and_fictional(self):
        intel = get_demo_intel("203.0.113.45")
        self.assertEqual(intel.abuse_confidence_score, 98)
        self.assertIn("synthetic", intel.isp.lower())
        self.assertEqual(get_demo_intel("10.10.15.22").country_code, "INTERNAL")

    def test_threat_intel_never_calls_network_in_demo_mode(self):
        env = {"SOC_DEMO_MODE": "1", "ABUSEIPDB_API_KEY": "test-only"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch(
            "src.threat_intel.requests.get"
        ) as get:
            report = check_ip_reputation("185.220.101.45")
        get.assert_not_called()
        self.assertEqual(report.abuse_confidence_score, 98)  # built-in mock


class DemoTriageTests(unittest.TestCase):
    def _triage_all(self):
        results = {}
        seen = {}
        for log in get_demo_logs():
            prior = seen.get(log.source_ip, 0)
            ctx = (
                f"REPEAT SOURCE IP: {log.source_ip} appeared in {prior} prior alert(s)."
                if prior
                else "No correlated prior activity found for this IP or user."
            )
            seen[log.source_ip] = prior + 1
            results[log.event_id] = analyze_alert_demo(log, get_demo_intel(log.source_ip), ctx)
        return results

    def test_expected_verdicts(self):
        r = self._triage_all()
        self.assertEqual((r["DEMO-1001"].verdict, r["DEMO-1001"].severity),
                         ("True Positive", "Critical"))
        self.assertEqual(r["DEMO-1001"].mitre_technique_id, "T1110")
        self.assertEqual((r["DEMO-1002"].verdict, r["DEMO-1002"].mitre_technique_id),
                         ("True Positive", "T1059.001"))
        self.assertEqual(r["DEMO-1003"].verdict, "False Positive")
        self.assertEqual(r["DEMO-1005"].verdict, "Suspicious")
        self.assertEqual(r["DEMO-1006"].mitre_technique_id, "T1071.004")
        self.assertEqual(r["DEMO-1007"].verdict, "False Positive")

    def test_repeat_ip_escalates_and_labels_demo(self):
        r = self._triage_all()
        self.assertIn("Correlation context escalates", r["DEMO-1004"].summary)
        for result in r.values():
            self.assertTrue(result.summary.startswith("[Demo heuristic"))


class DemoPipelineTests(unittest.TestCase):
    def test_process_logs_demo_without_keys_or_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "soc_alerts.db"
            blocklist = Path(tmp) / "firewall_blocklist.txt"
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(database, "DB_PATH", db_path))
                stack.enter_context(mock.patch.object(correlation_engine, "DB_PATH", db_path))
                stack.enter_context(mock.patch.object(soc_main, "BLOCKLIST_PATH", blocklist))
                stack.enter_context(mock.patch.dict(os.environ, {}, clear=True))
                net = stack.enter_context(mock.patch("src.threat_intel.requests.get"))
                processed = soc_main.process_logs(get_demo_logs())
                again = soc_main.process_logs(get_demo_logs())  # idempotent
            self.assertEqual(processed, len(get_demo_logs()))
            self.assertEqual(again, 0)
            net.assert_not_called()
            # Only the synthetic documentation-range attacker is auto-blocked.
            blocked = blocklist.read_text(encoding="utf-8")
            self.assertIn("203.0.113.45", blocked)
            self.assertIn("DEMO-SIMULATED", blocked)
            self.assertNotIn("10.10.15.22", blocked)


if __name__ == "__main__":
    unittest.main()
