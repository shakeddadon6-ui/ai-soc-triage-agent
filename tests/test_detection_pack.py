"""Unit tests for the Sigma detection pack + false-positive measurement.

Runs in the existing CI suite (python -m unittest discover -s tests):
no API keys, no network. A rule change that introduces a false positive
or misses a labeled attack event fails the build.

Run: python -m unittest tests.test_detection_pack -v
"""

import re
import unittest
import uuid

from src.detection_pack import (
    DetectionPackError,
    evaluate_pack,
    evaluate_rule,
    load_rules,
    load_test_cases,
)

MITRE_TAG_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


class TestRuleQuality(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()
        cls.cases = load_test_cases()

    def test_pack_has_ten_rules(self):
        self.assertEqual(len(self.rules), 10)

    def test_every_rule_has_test_data(self):
        self.assertEqual({r["_stem"] for r in self.rules}, set(self.cases))

    def test_rule_ids_are_unique_uuids(self):
        ids = [str(r["id"]) for r in self.rules]
        self.assertEqual(len(ids), len(set(ids)))
        for rule_id in ids:
            uuid.UUID(rule_id)  # raises if not a UUID

    def test_every_rule_has_mitre_technique_and_falsepositives(self):
        for rule in self.rules:
            with self.subTest(rule=rule["_stem"]):
                self.assertTrue(
                    any(MITRE_TAG_RE.match(str(t)) for t in rule["tags"]),
                    rule["tags"],
                )
                self.assertTrue(rule["falsepositives"])
                self.assertIn(rule["level"], {"low", "medium", "high", "critical"})

    def test_test_data_has_attack_and_benign_events(self):
        for stem, case in self.cases.items():
            with self.subTest(rule=stem):
                self.assertGreaterEqual(len(case["attack"]), 2)
                self.assertGreaterEqual(len(case["benign"]), 2)


class TestFalsePositiveMeasurement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = evaluate_pack()

    def test_no_false_positives_on_benign_events(self):
        for row in self.report["rules"]:
            with self.subTest(rule=row["rule"]):
                self.assertEqual(row["fp"], 0, row)
        self.assertEqual(self.report["totals"]["fp"], 0)
        self.assertEqual(self.report["totals"]["false_positive_rate"], 0.0)

    def test_all_attack_events_detected(self):
        for row in self.report["rules"]:
            with self.subTest(rule=row["rule"]):
                self.assertEqual(row["fn"], 0, row)
                self.assertEqual(row["tp"], row["attack_events"])
        self.assertEqual(self.report["totals"]["recall"], 1.0)
        self.assertEqual(self.report["totals"]["precision"], 1.0)

    def test_report_totals_cover_all_events(self):
        totals = self.report["totals"]
        self.assertEqual(totals["tp"] + totals["fn"], 20)
        self.assertEqual(totals["fp"] + totals["tn"], 20)


class TestSigmaSubsetEvaluator(unittest.TestCase):
    def _rule(self, detection):
        return {
            "_stem": "unit",
            "title": "unit",
            "id": str(uuid.uuid4()),
            "status": "test",
            "description": "unit",
            "logsource": {"product": "windows"},
            "detection": detection,
            "falsepositives": ["unit"],
            "level": "low",
            "tags": ["attack.t1059.001"],
        }

    def test_modifiers_and_condition_logic(self):
        rule = self._rule(
            {
                "selection": {"Image|endswith": "\\powershell.exe",
                              "CommandLine|contains|all": ["-enc", "hidden"]},
                "filter": {"User": "svc_backup"},
                "condition": "selection and not filter",
            }
        )
        event = {"Image": "C:\\Windows\\powershell.exe",
                 "CommandLine": "powershell -w hidden -enc AAA", "User": "analyst"}
        self.assertTrue(evaluate_rule(rule, event))
        self.assertFalse(evaluate_rule(rule, {**event, "User": "svc_backup"}))
        self.assertFalse(evaluate_rule(rule, {**event, "CommandLine": "powershell -enc AAA"}))

    def test_one_of_selection_pattern(self):
        rule = self._rule(
            {
                "selection_a": {"EventID": 1102},
                "selection_b": {"EventID": 104},
                "condition": "1 of selection_*",
            }
        )
        self.assertTrue(evaluate_rule(rule, {"EventID": 104}))
        self.assertFalse(evaluate_rule(rule, {"EventID": 4624}))

    def test_unknown_selection_in_condition_raises(self):
        rule = self._rule({"selection": {"EventID": 1}, "condition": "selection_typo"})
        with self.assertRaises(DetectionPackError):
            evaluate_rule(rule, {"EventID": 1})


if __name__ == "__main__":
    unittest.main()
