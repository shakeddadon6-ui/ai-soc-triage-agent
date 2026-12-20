"""Labeled-dataset evaluation: precision/recall gate for CI.

Runs the offline demo heuristic over ~50 hand-labeled synthetic alerts.
No API keys, no network. The thresholds are a regression gate: if a triage
change drops precision or recall below 0.85 on this set, CI fails.
"""

import unittest
from pathlib import Path

from src.demo_triage import analyze_alert_demo
from src.evaluation import evaluate, load_labeled_dataset
from src.models import RawSecurityLog, ThreatIntelReport

DATASET = Path(__file__).resolve().parent.parent / "sample_data" / "labeled_alerts.json"


def _demo_predict(case):
    log = RawSecurityLog(**case["log"])
    intel = ThreatIntelReport(
        ip_address=log.source_ip,
        abuse_confidence_score=case["abuse_score"],
        country_code="XX",
        isp="synthetic evaluation fixture",
        total_reports=0,
    )
    return analyze_alert_demo(log, intel)


class DatasetTests(unittest.TestCase):
    def test_dataset_size_and_balance(self):
        cases = load_labeled_dataset(DATASET)  # validates synthetic IPs too
        self.assertGreaterEqual(len(cases), 50)
        labels = [c["label"] for c in cases]
        self.assertGreaterEqual(labels.count("malicious"), 20)
        self.assertGreaterEqual(labels.count("benign"), 20)


class MetricsMathTests(unittest.TestCase):
    def test_precision_recall_with_stub_predictor(self):
        cases = load_labeled_dataset(DATASET)[:4]
        verdicts = iter(["True Positive", "False Positive",
                         "Suspicious", "False Positive"])
        metrics = evaluate(cases, lambda case: next(verdicts))
        self.assertEqual(metrics["total"], 4)
        self.assertEqual(
            metrics["true_positives"] + metrics["false_positives"]
            + metrics["true_negatives"] + metrics["false_negatives"],
            4,
        )


class DemoHeuristicGateTests(unittest.TestCase):
    def test_precision_and_recall_above_gate(self):
        cases = load_labeled_dataset(DATASET)
        metrics = evaluate(cases, _demo_predict)
        print(
            f"\n[evaluation] n={metrics['total']} "
            f"precision={metrics['precision']:.3f} "
            f"recall={metrics['recall']:.3f} f1={metrics['f1']:.3f} "
            f"errors={metrics['errors']}"
        )
        self.assertGreaterEqual(metrics["precision"], 0.85)
        self.assertGreaterEqual(metrics["recall"], 0.85)


if __name__ == "__main__":
    unittest.main()
