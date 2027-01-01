"""Radar -> SOC handoff: payload validation, triage, frontend, packaging."""

import base64
import json
import unittest
from ipaddress import IPv4Address
from pathlib import Path

from src.demo_triage import analyze_alert_demo
from src.models import ThreatIntelReport
from src.radar_import import parse_radar_payload, radar_event_to_log

ROOT = Path(__file__).resolve().parent.parent

EVENT = {
    "event_id": "RADAR-203.0.113.42-4444",
    "timestamp": "2026-12-20T09:00:00Z",
    "source_ip": "203.0.113.42",
    "destination_host": "demo-node",
    "user": "radar-sensor",
    "event_type": "RADAR_C2_CONNECTION",
    "raw_message": "3D Cyber Radar flagged demo-tor-probe -> 203.0.113.42:4444. Radar risk score 100/100.",
    "failed_attempts": 0,
    "abuse": 100,
    "risk_score": 100,
    "source": "3d-cyber-radar",
}


def encode(event):
    raw = json.dumps(event).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class RadarImportTests(unittest.TestCase):
    def test_source_ip_is_not_repaired_or_truncated(self):
        for ip in ("192.0.\u200b2.1", "192.0.2.1\0", "fe80::1%eth0",
                   "ffff:ffff:ffff:ffff:ffff:ffff:192.168.100.100x"):
            with self.subTest(ip=ip):
                log, _ = parse_radar_payload(encode({"source_ip": ip}))
                self.assertEqual(log.source_ip, str(IPv4Address(0)))
        log, _ = radar_event_to_log({"source_ip": {}, "src_ip": " 192.0.2.1 "})
        self.assertEqual(log.source_ip, "192.0.2.1")

    def test_score_contract_matches_demo(self):
        for value, expected in (("", 91), (None, 91), (0, 0), (" 87.5 ", 87),
                                ("1_0", 0), ("1e2", 0), ("9" * 400, 0), (10**400, 0),
                                (float("nan"), 0), (float("inf"), 0), (True, 0)):
            with self.subTest(value=value):
                _, score = radar_event_to_log({"abuse": value, "risk_score": 91})
                self.assertEqual(score, expected)
        log, _ = radar_event_to_log({"failed_attempts": "12.9"})
        self.assertEqual(log.failed_attempts, 12)

    def test_reject_malformed_payloads(self):
        for raw in (b'{"user":"\xff"}', b'{"abuse":NaN}', b'{"abuse":Infinity}',
                    b"[" * 1200 + b"]" * 1200):
            with self.subTest(prefix=raw[:16]), self.assertRaises(ValueError):
                parse_radar_payload(base64.urlsafe_b64encode(raw).decode("ascii"))
        with self.assertRaises(ValueError):
            parse_radar_payload("e30==")  # extra padding on {}

    def test_roundtrip_payload(self):
        log, abuse = parse_radar_payload(encode(EVENT))
        self.assertEqual(log.source_ip, "203.0.113.42")
        self.assertEqual(log.event_type, "RADAR_C2_CONNECTION")
        self.assertEqual(abuse, 100)

    def test_sample_file_matches_ingest_format(self):
        sample = json.loads((ROOT / "sample_data/radar_event.json").read_text())
        log, abuse = radar_event_to_log(sample[0])
        self.assertEqual(log.event_id, EVENT["event_id"])
        self.assertEqual(abuse, 100)

    def test_untrusted_payload_is_sanitized(self):
        bad = dict(EVENT, source_ip="not-an-ip", abuse=9999, failed_attempts=-5,
                   raw_message="x" * 5000, event_id="a b<script>")
        log, abuse = radar_event_to_log(bad)
        self.assertEqual(log.source_ip, str(IPv4Address(0)))
        self.assertEqual(abuse, 100)
        self.assertEqual(log.failed_attempts, 0)
        self.assertLessEqual(len(log.raw_message), 500)
        self.assertNotIn("<", log.event_id)

    def test_invalid_payloads_rejected(self):
        for payload in ("", "!!!not-base64!!!", encode([1, 2]), "A" * 5000):
            with self.assertRaises(ValueError):
                parse_radar_payload(payload)

    def test_radar_event_triages_as_c2(self):
        log, abuse = parse_radar_payload(encode(EVENT))
        intel = ThreatIntelReport(ip_address=log.source_ip,
                                  abuse_confidence_score=abuse,
                                  country_code="DE", isp="synthetic",
                                  total_reports=0)
        result = analyze_alert_demo(log, intel)
        self.assertEqual(result.verdict, "True Positive")
        self.assertIn(result.severity, ("High", "Critical"))
        self.assertEqual(result.mitre_technique_id, "T1071")
        self.assertIn("3D Cyber Radar", result.summary)


class PlatformPackagingTests(unittest.TestCase):
    def test_version_changelog_readme_agree(self):
        version = (ROOT / "VERSION").read_text().strip()
        self.assertEqual(version, "1.1.0")
        self.assertIn(f"[{version}]", (ROOT / "CHANGELOG.md").read_text())
        readme = (ROOT / "README.md").read_text()
        for marker in ("```mermaid", "docker compose up --build",
                       "3d-cyber-radar.vercel.app", "radar_event"):
            self.assertIn(marker, readme)

    def test_docker_is_safe_demo_by_default(self):
        dockerfile = (ROOT / "Dockerfile").read_text()
        compose = (ROOT / "docker-compose.yml").read_text()
        self.assertIn("SOC_DEMO_MODE=1", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        self.assertIn("requirements-demo.txt", dockerfile)
        self.assertNotIn("COPY .env", dockerfile)
        self.assertIn("cap_drop", compose)
        self.assertIn("read_only: true", compose)
        self.assertIn(".env", (ROOT / ".dockerignore").read_text())

    def test_demo_frontend_imports_radar_event(self):
        html = (ROOT / "demo/index.html").read_text(encoding="utf-8")
        module = (ROOT / "demo/radar_import.js").read_text(encoding="utf-8")
        self.assertIn('<script src="./radar_import.js"></script>', html)
        for marker in ("importRadarEvent", "https://3d-cyber-radar.vercel.app"):
            self.assertIn(marker, html)
        for marker in ("importRadarEvent", "radar_event", "Imported from 3D Cyber Radar"):
            self.assertIn(marker, module)

if __name__ == "__main__":
    unittest.main()
