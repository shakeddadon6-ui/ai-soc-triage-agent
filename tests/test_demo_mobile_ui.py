"""Regression tests for mobile demo UI bugs (demo/index.html).

Bugs covered:
1. Results were shown before pressing Run (runDemo() auto-ran on load).
2. Alerts table and MITRE heatmap were cut off / required sideways
   scrolling on mobile.
3. Purple-team output was not reset when pressing Replay.

Static checks only (no browser): they pin the exact mechanisms that fix
each bug so a future edit cannot silently reintroduce them. The Radar
handoff (?radar_event=...) is the one intentional auto-run and must stay.

Run: python -m unittest discover -s tests -v
"""

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "demo" / "index.html").read_text(
    encoding="utf-8"
)


def _function_body(name: str) -> str:
    start = HTML.index(f"function {name}(")
    nxt = HTML.index("\nfunction ", start + 1)
    return HTML[start:nxt]


def _mobile_css() -> str:
    marker = "@media (max-width:760px){"
    start = HTML.index(marker)
    return HTML[start:HTML.index("</style>", start)]


class NoResultsBeforeRunTests(unittest.TestCase):
    def test_no_bare_autorun_on_load(self):
        self.assertIsNone(
            re.search(r"(?m)^runDemo\(\);$", HTML),
            "runDemo() must not auto-run on page load",
        )

    def test_radar_handoff_still_auto_runs(self):
        loader = '<script src="./radar_import.js"></script>'
        self.assertIn(loader, HTML)
        call = re.search(
            r"if \(importRadarEvent\(\{\s*search: location\.search,\s*logs: LOGS,\s*banner: document\.getElementById\(\"radarBanner\"\),\s*\}\)\) \{ runDemo\(\); \}",
            HTML,
            re.S,
        )
        self.assertIsNotNone(call, "the radar handoff must call importRadarEvent with search, logs and banner")
        self.assertLess(HTML.index(loader), call.start())

    def test_initial_empty_state(self):
        self.assertIn('class="empty-row"', HTML)
        self.assertIn("No results yet", HTML)
        for metric in ("mTotal", "mTP", "mFP", "mHigh"):
            self.assertRegex(HTML, rf'id="{metric}">0<')
        self.assertIn('id="dSummary" style="display:none"', HTML)
        self.assertIn('id="dAction" style="display:none"', HTML)
        for btn in ("dlReport", "dlSigma", "dlYara"):
            self.assertRegex(HTML, rf'id="{btn}" disabled')

    def test_select_row_reveals_detail_and_downloads(self):
        body = _function_body("selectRow")
        self.assertIn('summaryEl.style.display = ""', body)
        self.assertIn('actionEl.style.display = ""', body)
        self.assertIn("disabled = false", body)


class MobileLayoutTests(unittest.TestCase):
    def test_table_becomes_labelled_cards_on_mobile(self):
        css = _mobile_css()
        self.assertIn("table { min-width:0; }", css)
        self.assertIn("thead { display:none; }", css)
        self.assertIn("content:attr(data-label)", css)
        self.assertIn(".panel { padding:14px; overflow-x:visible; }", css)

    def test_every_row_cell_has_a_mobile_label(self):
        body = _function_body("runDemo")
        for label in ("Event", "Severity", "Verdict", "Source IP",
                      "Target", "MITRE", "Confidence"):
            self.assertRegex(body, rf'"data-label"\s*:\s*"{re.escape(label)}"')

    def test_heatmap_wraps_instead_of_scrolling_offscreen(self):
        css = _mobile_css()
        self.assertRegex(css, r"\.heatmap \{ display:grid;")
        self.assertIn("overflow-x:visible", css)
        self.assertIn(".heat-col { min-width:0; }", css)


class PurpleResetOnReplayTests(unittest.TestCase):
    def test_run_demo_clears_purple_output(self):
        self.assertIn('onclick="runDemo()">↻ Replay</button>', HTML)
        body = _function_body("runDemo")
        self.assertIn('document.getElementById("purpleOut").replaceChildren();', body)

    def test_run_demo_cancels_pending_row_timers(self):
        body = _function_body("runDemo")
        self.assertIn("rowTimers.forEach(clearTimeout)", body)


@unittest.skipUnless(shutil.which("node"), "node not available")
class DemoScriptSyntaxTests(unittest.TestCase):
    def test_inline_script_parses(self):
        script = re.search(r"<script>(.*?)</script>", HTML, re.S).group(1)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".js", delete=False, encoding="utf-8"
        ) as fh:
            fh.write(script)
            path = fh.name
        result = subprocess.run(
            ["node", "--check", path], capture_output=True, text=True
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
