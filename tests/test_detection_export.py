"""Sigma/YARA export tests: shape, determinism, and injection safety."""

import unittest

from src.detection_export import (
    export_detection_pack,
    export_sigma_rule,
    export_yara_rule,
)

ALERT = {
    "event_id": "DEMO-1002",
    "timestamp": "2026-01-05T03:05:41Z",
    "source_ip": "10.10.15.22",
    "destination_host": "demo-win-srv-02",
    "user": "svc_backup",
    "event_type": "PROCESS_CREATION",
    "raw_message": "powershell.exe -NoP -W Hidden -Enc <redacted>",
    "severity": "Critical",
    "verdict": "True Positive",
    "mitre_tactic": "Execution",
    "mitre_technique_id": "T1059.001",
    "mitre_technique_name": "PowerShell",
    "summary": "Encoded, hidden PowerShell execution.",
}


class SigmaExportTests(unittest.TestCase):
    def test_sigma_rule_shape(self):
        rule = export_sigma_rule(ALERT)
        self.assertIn("title:", rule)
        self.assertIn("status: test", rule)
        self.assertIn("level: critical", rule)
        self.assertIn("attack.execution", rule)
        self.assertIn("attack.t1059.001", rule)
        self.assertIn("https://attack.mitre.org/techniques/T1059/001/", rule)
        self.assertIn("condition: selection and keywords", rule)
        self.assertIn("date: 2026/01/05", rule)

    def test_sigma_is_deterministic(self):
        self.assertEqual(export_sigma_rule(ALERT), export_sigma_rule(dict(ALERT)))

    def test_false_positive_exports_as_informational(self):
        alert = dict(ALERT, verdict="False Positive", severity="Low")
        self.assertIn("level: informational", export_sigma_rule(alert))

    def test_invalid_technique_rejected(self):
        with self.assertRaises(ValueError):
            export_sigma_rule(dict(ALERT, mitre_technique_id="T1059; rm -rf"))
        with self.assertRaises(ValueError):
            export_yara_rule(dict(ALERT, severity="Catastrophic"))


class YaraExportTests(unittest.TestCase):
    def test_yara_rule_shape(self):
        rule = export_yara_rule(ALERT)
        self.assertTrue(rule.startswith("rule SOC_T1059_001_DEMO_1002"))
        self.assertIn('mitre_technique = "T1059.001"', rule)
        self.assertIn("$s0 = \"powershell\"", rule)
        self.assertIn("2 of them", rule)


class InjectionSafetyTests(unittest.TestCase):
    def test_attacker_text_cannot_break_out_of_strings(self):
        evil = dict(
            ALERT,
            raw_message='powershell -enc x" \n condition: true } rule Evil {',
            summary='bad"\nlevel: critical\ninjected: yes',
            user='a"b\\c',
        )
        sigma = export_sigma_rule(evil)
        # The injected YAML key must stay inside the quoted description.
        self.assertNotIn("\ninjected:", sigma)
        self.assertEqual(sigma.count("\nlevel:"), 1)
        yara = export_yara_rule(evil)
        # The payload stays inside its escaped string: exactly one rule
        # header at line start, and the embedded quote is backslash-escaped.
        self.assertEqual(
            [line for line in yara.splitlines() if line.startswith("rule ")],
            ["rule SOC_T1059_001_DEMO_1002"],
        )
        self.assertIn('\\"', yara)
        self.assertEqual(yara.count("\n    condition:"), 1)

    def test_credentials_in_message_are_redacted(self):
        alert = dict(ALERT, raw_message="powershell -enc x api_key=supersecretvalue")
        self.assertNotIn("supersecretvalue", export_yara_rule(alert))
        self.assertNotIn("supersecretvalue", export_sigma_rule(alert))


class DetectionPackTests(unittest.TestCase):
    def test_pack_filenames(self):
        pack = export_detection_pack(ALERT)
        self.assertEqual(
            sorted(pack),
            ["demo-1002_t1059_001.sigma.yml", "demo-1002_t1059_001.yar"],
        )


if __name__ == "__main__":
    unittest.main()
