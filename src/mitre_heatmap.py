"""MITRE ATT&CK coverage heatmap aggregation.

Turns a list of triaged alerts (dicts or ``TriageResult``-like objects) into
a tactic x technique matrix with counts and worst severity per cell, plus
Markdown and self-contained HTML renderers. The static demo renders the same
matrix client-side; this module is the server-side source of truth a
dashboard can import.

Pure standard library, offline, deterministic ordering (enterprise tactic
order, then technique id).
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Mapping
from typing import Any

# Enterprise ATT&CK tactics in kill-chain order.
TACTICS = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)

_TACTIC_BY_LOWER = {t.lower(): t for t in TACTICS}
_SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _single_line(value: object) -> str:
    """Flatten CR/LF and trim whitespace for safe matrix/display values."""
    text = "" if value is None else str(value)
    return text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").strip()


def _table_cell(value: object) -> str:
    """Sanitize untrusted values embedded inside Markdown table cells."""
    return _single_line(value).replace("|", "\\|")


def _field(alert: Any, name: str, default: Any = "") -> Any:
    if isinstance(alert, Mapping):
        value = alert.get(name, default)
    else:
        value = getattr(alert, name, default)
    return default if value is None else value


def build_heatmap(alerts: Iterable[Any]) -> dict[str, Any]:
    """Aggregate alerts into a tactic -> technique heatmap structure.

    Returns ``{"tactics": {tactic: {technique_id: cell}}, "totals": {...}}``
    where each cell has ``name``, ``count``, ``max_severity`` and
    ``verdicts`` counts. Alerts without a valid technique id are counted in
    ``totals["unmapped"]`` instead of being silently dropped.
    """
    tactics: dict[str, dict[str, dict[str, Any]]] = {t: {} for t in TACTICS}
    total = 0
    unmapped = 0
    for alert in alerts:
        total += 1
        technique = (
            _single_line(_field(alert, "mitre_technique_id"))
            or _single_line(_field(alert, "tech"))
        ).upper()
        if not _TECHNIQUE_RE.fullmatch(technique):
            unmapped += 1
            continue
        raw_tactic = _single_line(_field(alert, "mitre_tactic")) or _single_line(
            _field(alert, "tactic")
        )
        if not raw_tactic:
            tactic = "Initial Access"
        else:
            tactic = _TACTIC_BY_LOWER.get(raw_tactic.lower(), raw_tactic)
            tactics.setdefault(tactic, {})
        severity = _single_line(_field(alert, "severity", "Low")).title()
        if severity not in _SEVERITY_RANK:
            severity = "Low"
        verdict = _single_line(_field(alert, "verdict", "Suspicious")) or "Suspicious"
        name = (
            _single_line(_field(alert, "mitre_technique_name"))
            or _single_line(_field(alert, "techName"))
            or technique
        )
        cell = tactics[tactic].setdefault(
            technique,
            {
                "name": name,
                "count": 0,
                "max_severity": "Low",
                "verdicts": {},
            },
        )
        cell["count"] += 1
        if _SEVERITY_RANK[severity] > _SEVERITY_RANK[cell["max_severity"]]:
            cell["max_severity"] = severity
        cell["verdicts"][verdict] = cell["verdicts"].get(verdict, 0) + 1

    covered_tactics = sum(1 for cells in tactics.values() if cells)
    covered_techniques = sum(len(cells) for cells in tactics.values())
    return {
        "tactics": tactics,
        "totals": {
            "alerts": total,
            "unmapped": unmapped,
            "tactics_covered": covered_tactics,
            "tactics_total": len(TACTICS),
            "techniques_covered": covered_techniques,
        },
    }


def heatmap_rows(heatmap: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Flatten a heatmap into sorted rows with a 0..1 intensity per cell."""
    tactics = heatmap["tactics"]
    max_count = max(
        (cell["count"] for cells in tactics.values() for cell in cells.values()),
        default=0,
    )
    rows = []
    ordered = [t for t in TACTICS if t in tactics] + [
        t for t in tactics if t not in TACTICS
    ]
    for tactic in ordered:
        for technique in sorted(tactics[tactic]):
            cell = tactics[tactic][technique]
            rows.append(
                {
                    "tactic": tactic,
                    "technique_id": technique,
                    "technique_name": cell["name"],
                    "count": cell["count"],
                    "max_severity": cell["max_severity"],
                    "intensity": (cell["count"] / max_count) if max_count else 0.0,
                }
            )
    return rows


def render_heatmap_markdown(heatmap: Mapping[str, Any]) -> str:
    totals = heatmap["totals"]
    lines = [
        "## MITRE ATT&CK coverage heatmap",
        "",
        f"Alerts: {totals['alerts']} · tactics covered: "
        f"{totals['tactics_covered']}/{totals['tactics_total']} · "
        f"techniques covered: {totals['techniques_covered']} · "
        f"unmapped: {totals['unmapped']}",
        "",
        "| Tactic | Technique | Alerts | Worst severity | Heat |",
        "|---|---|---:|---|---|",
    ]
    for row in heatmap_rows(heatmap):
        heat = "█" * max(1, round(row["intensity"] * 10))
        lines.append(
            f"| {_table_cell(row['tactic'])} "
            f"| {_table_cell(row['technique_id'])} {_table_cell(row['technique_name'])} "
            f"| {_table_cell(row['count'])} | {_table_cell(row['max_severity'])} | {heat} |"
        )
    lines.append("")
    return "\n".join(lines)


_SEVERITY_COLOR = {
    "Critical": "rgba(255,59,92,.85)",
    "High": "rgba(249,115,22,.8)",
    "Medium": "rgba(245,158,11,.75)",
    "Low": "rgba(16,185,129,.65)",
}


def render_heatmap_html(heatmap: Mapping[str, Any]) -> str:
    """Self-contained, escaped HTML matrix (no external assets)."""
    rows = heatmap_rows(heatmap)
    by_tactic: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_tactic.setdefault(row["tactic"], []).append(row)
    ordered_tactics = list(TACTICS) + [t for t in by_tactic if t not in TACTICS]
    parts = ['<div class="mitre-heatmap" style="display:flex;gap:8px;overflow-x:auto">']
    for tactic in ordered_tactics:
        cells = by_tactic.get(tactic, [])
        parts.append(
            '<div style="min-width:118px;flex:1">'
            f'<div style="font-size:11px;font-weight:700;text-transform:uppercase;'
            f'letter-spacing:.5px;margin-bottom:6px">{html.escape(str(tactic))}</div>'
        )
        if not cells:
            parts.append(
                '<div style="border:1px dashed rgba(148,163,184,.35);border-radius:8px;'
                'padding:8px;font-size:11px;opacity:.55">no alerts</div>'
            )
        for row in cells:
            intensity = max(0.0, min(1.0, float(row["intensity"])))
            alpha = 0.35 + 0.65 * intensity
            severity = str(row["max_severity"])
            color = _SEVERITY_COLOR.get(severity, _SEVERITY_COLOR["Low"])
            tech_id = html.escape(str(row["technique_id"]))
            tech_name = html.escape(str(row["technique_name"]))
            count = html.escape(str(row["count"]))
            sev_label = html.escape(severity)
            parts.append(
                f'<div title="{tech_name}" '
                f'style="background:{color};'
                f'opacity:{alpha:.2f};border-radius:8px;padding:8px;margin-bottom:6px;'
                f'color:#fff;font-size:12px">'
                f"<b>{tech_id}</b><br>"
                f"{tech_name}<br>"
                f"×{count} · {sev_label}</div>"
            )
        parts.append("</div>")
    parts.append("</div>")
    return "".join(parts)
