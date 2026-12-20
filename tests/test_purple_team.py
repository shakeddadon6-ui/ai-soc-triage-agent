"""Purple-team simulator tests (stub triage, plus demo-heuristic coverage)."""

import unittest

from src.purple_team import SCENARIOS, list_scenarios, simulate


class ScenarioCatalogTests(unittest.TestCase):
    def test_catalog_shape(self):
        catalog = list_scenarios()
        self.assertGreaterEqual(len(catalog), 3)
        for entry in catalog:
            self.assertIn(entry["id"], SCENARIOS)
            self.assertTrue(SCENARIOS[entry["id"]]["steps"])

    def test_unknown_scenario_rejected(self):
        with self.assertRaises(ValueError):
            simulate("nope", lambda step: "True Positive")


class SimulateTests(unittest.TestCase):
    def test_coverage_and_gaps_with_stub(self):
        verdicts = iter(["True Positive", "Suspicious", "False Positive"])
        result = simulate(
            "dns-exfiltration", lambda step: next(verdicts)
        )
        self.assertEqual(result["detected"], 2)
        self.assertEqual(result["total_steps"], 3)
        self.assertAlmostEqual(result["coverage"], 2 / 3)
        self.assertEqual(len(result["gaps"]), 1)

    def test_all_detected(self):
        result = simulate(
            "credential-stuffing-to-ransomware", lambda step: "True Positive"
        )
        self.assertEqual(result["coverage"], 1.0)
        self.assertEqual(result["gaps"], [])


class DemoHeuristicCoverageTests(unittest.TestCase):
    """The shipped scenarios against the real offline demo heuristic."""

    def _triage(self, step):
        from src.demo_triage import analyze_alert_demo
        from src.models import RawSecurityLog, ThreatIntelReport

        log = RawSecurityLog(**step["log"])
        intel = ThreatIntelReport(
            ip_address=log.source_ip,
            abuse_confidence_score=step["abuse_score"],
            country_code="XX",
            isp="synthetic purple-team fixture",
            total_reports=0,
        )
        return analyze_alert_demo(log, intel)

    def test_ransomware_chain_fully_detected(self):
        result = simulate("credential-stuffing-to-ransomware", self._triage)
        self.assertEqual(result["coverage"], 1.0, result)

    def test_dns_chain_has_exactly_the_known_gap(self):
        result = simulate("dns-exfiltration", self._triage)
        self.assertEqual(result["detected"], 2, result)
        self.assertIn("Quiet valid-account", result["gaps"][0])

    def test_privileged_chain_fully_detected(self):
        result = simulate("privileged-account-abuse", self._triage)
        self.assertEqual(result["coverage"], 1.0, result)


if __name__ == "__main__":
    unittest.main()
