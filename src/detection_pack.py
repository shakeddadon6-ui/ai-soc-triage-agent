"""Detection pack: load Sigma rules, evaluate them against labeled events,
and measure true/false positives.

The pack lives in ``detections/``:

- ``detections/sigma/*.yml``  -- Sigma rules (MITRE ATT&CK tags, falsepositives)
- ``detections/tests/*.json`` -- per-rule labeled events:
  ``{"rule": "<stem>", "attack": [event, ...], "benign": [event, ...]}``

Supported Sigma subset (enough for this pack, deliberately explicit):
field selections with modifiers ``contains``, ``startswith``, ``endswith``,
``all``, ``gt``/``gte``/``lt``/``lte`` and ``exists``; list values mean OR
(unless ``all``); conditions with ``and``/``or``/``not``, parentheses and
``1 of <pattern>`` / ``all of <pattern>`` over selection names.
Field matching is case-insensitive for strings, like Sigma backends.

Run the measurement report:

    python -m detections.evaluate            # human-readable table
    python -m detections.evaluate --json     # machine-readable

No network, no API keys. PyYAML is the only dependency (requirements.txt).
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = REPO_ROOT / "detections" / "sigma"
TESTS_DIR = REPO_ROOT / "detections" / "tests"

REQUIRED_RULE_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "logsource",
    "detection",
    "falsepositives",
    "level",
    "tags",
)
_NUMERIC_MODIFIERS = ("gt", "gte", "lt", "lte")
_SUPPORTED_MODIFIERS = frozenset(
    {"contains", "startswith", "endswith", "all", "exists", *_NUMERIC_MODIFIERS}
)


class DetectionPackError(Exception):
    """Raised for malformed rules, test data, or unsupported Sigma syntax."""


# --------------------------------------------------------------------------
# Loading / validation
# --------------------------------------------------------------------------
def load_rules(sigma_dir: Path = SIGMA_DIR) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for path in sorted(Path(sigma_dir).glob("*.yml")):
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise DetectionPackError(f"{path.name}: invalid YAML: {exc}") from exc
        if not isinstance(rule, dict):
            raise DetectionPackError(f"{path.name}: rule must be a YAML mapping")
        rule["_path"] = path
        rule["_stem"] = path.stem
        validate_rule(rule)
        rules.append(rule)
    return rules


def validate_rule(rule: dict[str, Any]) -> None:
    name = rule.get("_stem", rule.get("title", "<unnamed>"))
    for field_name in REQUIRED_RULE_FIELDS:
        if not rule.get(field_name):
            raise DetectionPackError(f"{name}: missing required field {field_name!r}")
    detection = rule["detection"]
    if not isinstance(detection, dict) or not str(detection.get("condition") or "").strip():
        raise DetectionPackError(f"{name}: detection.condition is required")
    selections = [k for k in detection if k != "condition"]
    if not selections:
        raise DetectionPackError(f"{name}: detection needs at least one selection")
    for sel_name in selections:
        if not isinstance(detection[sel_name], dict):
            raise DetectionPackError(
                f"{name}: selection {sel_name!r} must be a mapping"
            )
    tags = rule["tags"]
    if not isinstance(tags, list):
        raise DetectionPackError(f"{name}: tags must be a list")
    if not any(str(t).startswith("attack.t") for t in tags):
        raise DetectionPackError(
            f"{name}: tags must include a MITRE technique (attack.tXXXX)"
        )
    if not isinstance(rule["falsepositives"], list) or not rule["falsepositives"]:
        raise DetectionPackError(f"{name}: falsepositives must be a non-empty list")


def load_test_cases(tests_dir: Path = TESTS_DIR) -> dict[str, dict[str, Any]]:
    cases: dict[str, dict[str, Any]] = {}
    for path in sorted(Path(tests_dir).glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DetectionPackError(f"{path.name}: invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise DetectionPackError(f"{path.name}: test file must be a JSON object")
        stem = data.get("rule") or path.stem
        if stem != path.stem:
            raise DetectionPackError(f"{path.name}: 'rule' must match the file name")
        for label in ("attack", "benign"):
            events = data.get(label)
            if not isinstance(events, list) or not events:
                raise DetectionPackError(f"{path.name}: {label!r} needs >= 1 event")
            if not all(isinstance(event, dict) for event in events):
                raise DetectionPackError(
                    f"{path.name}: every {label!r} entry must be a JSON object"
                )
        cases[stem] = data
    return cases


# --------------------------------------------------------------------------
# Sigma subset evaluation
# --------------------------------------------------------------------------
def _match_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if "exists" in modifiers:
        return (actual is not None) is bool(expected)
    if actual is None:
        return False
    if isinstance(actual, list):
        return any(_match_value(item, expected, modifiers) for item in actual)
    for mod in _NUMERIC_MODIFIERS:
        if mod in modifiers:
            if isinstance(actual, bool) or isinstance(expected, bool):
                return False
            try:
                left, right = float(actual), float(expected)
            except (TypeError, ValueError):
                return False
            return {
                "gt": left > right,
                "gte": left >= right,
                "lt": left < right,
                "lte": left <= right,
            }[mod]
    actual_s, expected_s = str(actual).lower(), str(expected).lower()
    if "contains" in modifiers:
        return expected_s in actual_s
    if "startswith" in modifiers:
        return actual_s.startswith(expected_s)
    if "endswith" in modifiers:
        return actual_s.endswith(expected_s)
    if isinstance(expected, bool) or isinstance(actual, bool):
        return actual is expected or actual_s == expected_s
    return actual_s == expected_s


def _match_selection(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    if not isinstance(selection, dict):
        raise DetectionPackError(f"selection must be a mapping, got {type(selection)}")
    if not isinstance(event, dict):
        raise DetectionPackError(f"event must be a mapping, got {type(event)}")
    for field_expr, expected in selection.items():
        parts = str(field_expr).split("|")
        field_name, modifiers = parts[0], [p.lower() for p in parts[1:]]
        unknown_mods = [m for m in modifiers if m not in _SUPPORTED_MODIFIERS]
        if unknown_mods:
            raise DetectionPackError(
                f"unsupported Sigma modifier(s) in {field_expr!r}: {unknown_mods}"
            )
        actual = event.get(field_name)
        values = expected if isinstance(expected, list) else [expected]
        if not values:
            raise DetectionPackError(
                f"selection field {field_expr!r} has an empty value list"
            )
        if "all" in modifiers:
            if not all(_match_value(actual, v, modifiers) for v in values):
                return False
        elif not any(_match_value(actual, v, modifiers) for v in values):
            return False
    return True


_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class _ConditionParser:
    """Recursive-descent parser for Sigma condition expressions."""

    def __init__(self, condition: str, selection_results: dict[str, bool]):
        self.tokens = _TOKEN_RE.findall(condition)
        self.pos = 0
        self.results = selection_results
        self.condition = condition

    def parse(self) -> bool:
        value = self._parse_or()
        if self.pos != len(self.tokens):
            raise DetectionPackError(f"unparsed condition tail: {self.condition!r}")
        return value

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        token = self._peek()
        if token is None:
            raise DetectionPackError(f"unexpected end of condition: {self.condition!r}")
        self.pos += 1
        return token

    def _parse_or(self) -> bool:
        value = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._next()
            value = self._parse_and() or value
        return value

    def _parse_and(self) -> bool:
        value = self._parse_unary()
        while (self._peek() or "").lower() == "and":
            self._next()
            value = self._parse_unary() and value
        return value

    def _parse_unary(self) -> bool:
        token = self._peek()
        if token is None:
            raise DetectionPackError(f"unexpected end of condition: {self.condition!r}")
        lowered = token.lower()
        if lowered == "not":
            self._next()
            return not self._parse_unary()
        if token == "(":
            self._next()
            value = self._parse_or()
            if self._next() != ")":
                raise DetectionPackError(f"missing ')' in condition: {self.condition!r}")
            return value
        if (
            lowered in ("1", "all")
            and (self.tokens[self.pos + 1 : self.pos + 2] or [""])[0].lower() == "of"
        ):
            quantifier = lowered
            self._next()  # 1 / all
            self._next()  # of
            pattern = self._next()
            matched = [
                v for k, v in self.results.items() if fnmatch.fnmatchcase(k, pattern)
            ]
            if not matched:
                raise DetectionPackError(
                    f"condition pattern {pattern!r} matches no selection"
                )
            return any(matched) if quantifier == "1" else all(matched)
        name = self._next()
        if name not in self.results:
            raise DetectionPackError(f"condition references unknown selection {name!r}")
        return self.results[name]


def evaluate_rule(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """True if the Sigma rule fires on this (flat) event dict."""
    detection = rule["detection"]
    results = {
        name: _match_selection(selection, event)
        for name, selection in detection.items()
        if name != "condition"
    }
    return _ConditionParser(str(detection["condition"]), results).parse()


# --------------------------------------------------------------------------
# False-positive measurement
# --------------------------------------------------------------------------
def evaluate_pack(
    sigma_dir: Path = SIGMA_DIR, tests_dir: Path = TESTS_DIR
) -> dict[str, Any]:
    """Run every rule over its labeled attack/benign events.

    Returns a report dict with per-rule TP/FP/FN/TN and totals including
    precision, recall and the benign false-positive rate.
    """
    rules = load_rules(sigma_dir)
    cases = load_test_cases(tests_dir)
    per_rule: list[dict[str, Any]] = []
    totals: dict[str, Any] = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for rule in rules:
        stem = rule["_stem"]
        if stem not in cases:
            raise DetectionPackError(f"{stem}: no test data in detections/tests/")
        case = cases[stem]
        tp = sum(1 for e in case["attack"] if evaluate_rule(rule, e))
        fn = len(case["attack"]) - tp
        fp = sum(1 for e in case["benign"] if evaluate_rule(rule, e))
        tn = len(case["benign"]) - fp
        for key, value in (("tp", tp), ("fp", fp), ("fn", fn), ("tn", tn)):
            totals[key] += value
        per_rule.append(
            {
                "rule": stem,
                "title": rule["title"],
                "level": rule["level"],
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "attack_events": len(case["attack"]),
                "benign_events": len(case["benign"]),
            }
        )
    orphan_cases = sorted(set(cases) - {r["_stem"] for r in rules})
    if orphan_cases:
        raise DetectionPackError(f"test data without a rule: {orphan_cases}")
    tp, fp, fn, tn = totals["tp"], totals["fp"], totals["fn"], totals["tn"]
    totals["precision"] = tp / (tp + fp) if (tp + fp) else 1.0
    totals["recall"] = tp / (tp + fn) if (tp + fn) else 0.0
    totals["false_positive_rate"] = fp / (fp + tn) if (fp + tn) else 0.0
    return {"rules": per_rule, "totals": totals, "rule_count": len(rules)}


def format_report(report: dict[str, Any]) -> str:
    lines = [
        f"Detection pack: {report['rule_count']} Sigma rules",
        f"{'rule':<52} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3}",
        "-" * 68,
    ]
    for row in report["rules"]:
        lines.append(
            f"{row['rule']:<52} {row['tp']:>3} {row['fp']:>3} {row['fn']:>3} {row['tn']:>3}"
        )
    t = report["totals"]
    lines += [
        "-" * 68,
        f"Totals: TP={t['tp']} FP={t['fp']} FN={t['fn']} TN={t['tn']}",
        f"Precision={t['precision']:.3f}  Recall={t['recall']:.3f}  "
        f"False-positive rate={t['false_positive_rate']:.3f} "
        f"({t['fp']}/{t['fp'] + t['tn']} benign events)",
    ]
    return "\n".join(lines)
