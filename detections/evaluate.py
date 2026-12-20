"""Measure the detection pack's false positives and report the result.

Usage (from the repository root):

    python -m detections.evaluate          # table + totals
    python -m detections.evaluate --json   # machine-readable report

Exit code is 1 if any benign event fires a rule (false positive) or any
attack event is missed, so the script can gate CI or a pre-commit check.
The same measurement runs in the unit suite (tests/test_detection_pack.py).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detection_pack import evaluate_pack, format_report  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="print JSON report")
    args = parser.parse_args(argv)

    report = evaluate_pack()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_report(report))
    totals = report["totals"]
    return 1 if (totals["fp"] or totals["fn"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
