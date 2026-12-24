"""Labeled-dataset evaluation: precision / recall for the triage verdicts.

The dataset (``sample_data/labeled_alerts.json``) is ~50 synthetic,
hand-labeled alerts. A case is *malicious* or *benign*; a prediction counts
as positive when the triage verdict is ``True Positive`` or ``Suspicious``
(i.e. the alert is escalated to an analyst instead of auto-closed), which is
the operationally meaningful threshold for a SOC queue.

Pure standard library and predictor-agnostic: pass any callable that maps a
case to a verdict string / dict / object with a ``verdict`` attribute, so the
same harness measures the offline demo heuristic in CI and can measure the
LLM engine offline when a key is available.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Hashable, Iterable, Mapping
from pathlib import Path
from typing import Any

POSITIVE_VERDICTS = {"True Positive", "Suspicious"}
LABELS = {"malicious", "benign"}
_LOG_FIELDS = (
    "event_id",
    "timestamp",
    "source_ip",
    "destination_host",
    "user",
    "event_type",
    "raw_message",
    "failed_attempts",
)
_DOCUMENTATION_NETS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)


def validate_case(case: Mapping[str, Any]) -> None:
    """Raise ``ValueError`` if a labeled case is malformed or unsafe."""
    if not isinstance(case, Mapping):
        raise ValueError("case must be a mapping object")
    case_id = case.get("id")
    label = case.get("label")
    if not isinstance(label, str) or label not in LABELS:
        raise ValueError(f"case {case_id!r}: label must be one of {LABELS}")
    log = case.get("log")
    if not isinstance(log, Mapping):
        raise ValueError(f"case {case_id!r}: missing log object")
    for field in _LOG_FIELDS:
        if field not in log:
            raise ValueError(f"case {case_id!r}: log missing {field}")
    raw_ip = log["source_ip"]
    try:
        ip = ipaddress.ip_address(str(raw_ip))
    except ValueError as exc:
        raise ValueError(
            f"case {case_id!r}: invalid source_ip {raw_ip!r}"
        ) from exc
    check_ip = (
        ip.ipv4_mapped
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped
        else ip
    )
    if not (check_ip.is_private or any(check_ip in net for net in _DOCUMENTATION_NETS)):
        raise ValueError(
            f"case {case_id!r}: source_ip {ip} is not synthetic "
            "(private or RFC 5737 documentation range required)"
        )
    score = case.get("abuse_score")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError(f"case {case_id!r}: abuse_score must be int 0..100")


def load_labeled_dataset(path: str | Path) -> list[dict[str, Any]]:
    """Load and validate the labeled dataset JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    cases = data.get("cases") if isinstance(data, Mapping) else data
    if not isinstance(cases, list) or not cases:
        raise ValueError("dataset must contain a non-empty list of cases")
    seen_ids: set[Hashable] = set()
    for case in cases:
        validate_case(case)
        case_id = case.get("id")
        if not isinstance(case_id, Hashable):
            raise ValueError(f"case id must be hashable: {case_id!r}")
        if case_id in seen_ids:
            raise ValueError(f"duplicate case id: {case_id!r}")
        seen_ids.add(case_id)
    return cases


def _verdict_of(prediction: Any) -> str:
    if isinstance(prediction, str):
        return prediction
    if isinstance(prediction, Mapping):
        raw = prediction.get("verdict")
        return "" if raw is None else str(raw)
    raw = getattr(prediction, "verdict", None)
    return "" if raw is None else str(raw)


def evaluate(
    cases: Iterable[Mapping[str, Any]],
    predict: Callable[[Mapping[str, Any]], Any],
) -> dict[str, Any]:
    """Run ``predict`` over labeled cases and return confusion-matrix metrics."""
    tp = fp = tn = fn = 0
    errors: list[dict[str, str]] = []
    for case in cases:
        validate_case(case)
        verdict = _verdict_of(predict(case))
        predicted_positive = verdict in POSITIVE_VERDICTS
        actually_malicious = case["label"] == "malicious"
        if predicted_positive and actually_malicious:
            tp += 1
        elif predicted_positive and not actually_malicious:
            fp += 1
            errors.append(
                {"id": str(case.get("id")), "kind": "false_positive", "verdict": verdict}
            )
        elif not predicted_positive and actually_malicious:
            fn += 1
            errors.append(
                {"id": str(case.get("id")), "kind": "false_negative", "verdict": verdict}
            )
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "total": total,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": (tp + tn) / total if total else 0.0,
        "errors": errors,
    }
