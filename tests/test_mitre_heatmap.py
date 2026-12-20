"""MITRE heatmap aggregation and rendering tests."""

import unittest

from src.mitre_heatmap import (
    build_heatmap,
    heatmap_rows,
    render_heatmap_html,
    render_heatmap_markdown,
)

ALERTS = [
    {"mitre_tactic": "Credential Access", "mitre_technique_id": "T1110",
     "mitre_technique_name": "Brute Force", "severity": "Critical",
     "verdict": "True Positive"},
    {"mitre_tactic": "Credential Access", "mitre_technique_id": "T1110",
     "mitre_technique_name": "Brute Force", "severity": "High",
     "verdict": "True Positive"},
    {"mitre_tactic": "Execution", "mitre_technique_id": "T1059.001",
     "mitre_technique_name": "PowerShell", "severity": "Critical",
     "verdict": "True Positive"},
    {"mitre_tactic": "", "mitre_technique_id": "not-a-technique",
     "severity": "Low", "verdict": "False Positive"},
]


class HeatmapTests(unittest.TestCase):
    def test_aggregation_and_totals(self):
        heatmap = build_heatmap(ALERTS)
        cell = heatmap["tactics"]["Credential Access"]["T1110"]
        self.assertEqual(cell["count"], 2)
        self.assertEqual(cell["max_severity"], "Critical")
        self.assertEqual(heatmap["totals"]["alerts"], 4)
        self.assertEqual(heatmap["totals"]["unmapped"], 1)
        self.assertEqual(heatmap["totals"]["tactics_covered"], 2)
        self.assertEqual(heatmap["totals"]["techniques_covered"], 2)

    def test_rows_sorted_by_tactic_order_with_intensity(self):
        rows = heatmap_rows(build_heatmap(ALERTS))
        self.assertEqual([r["technique_id"] for r in rows], ["T1059.001", "T1110"])
        self.assertEqual(rows[1]["intensity"], 1.0)
        self.assertEqual(rows[0]["intensity"], 0.5)

    def test_empty_input(self):
        heatmap = build_heatmap([])
        self.assertEqual(heatmap["totals"]["alerts"], 0)
        self.assertEqual(heatmap_rows(heatmap), [])

    def test_renderers_escape_and_include_cells(self):
        heatmap = build_heatmap(ALERTS)
        markdown = render_heatmap_markdown(heatmap)
        self.assertIn("T1110 Brute Force", markdown)
        self.assertIn("tactics covered: 2/14", markdown)
        html = render_heatmap_html(heatmap)
        self.assertIn("T1059.001", html)
        self.assertIn("Credential Access", html)

    def test_html_escapes_technique_name(self):
        evil = [dict(ALERTS[0], mitre_technique_name="<script>alert(1)</script>")]
        self.assertNotIn("<script>", render_heatmap_html(build_heatmap(evil)))


if __name__ == "__main__":
    unittest.main()
