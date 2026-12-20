# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-20

### Added
- **Wazuh alert import** (`src/wazuh_import.py`): parses real Wazuh
  `alerts.json` (JSONL or array) into the triage ingest shape, preserving
  rule id/level, severity mapping and MITRE ATT&CK, with untrusted-input
  sanitization. Sample mirrors the recorded brute-force run
  (`sample_data/wazuh_alerts.jsonl`). SIEM detects → SOC triages.
- **Published evidence card** for the real Threat Hunting run
  (`lab/evidence/wazuh-threat-hunting-2026-12-20.svg`): 197 alerts,
  10 authentication failures, MITRE Password Guessing / SSH / Brute Force.

## [1.0.0] - 2026-12-20

First packaged platform release, together with
[3d-cyber-radar](https://github.com/shakeddadon6-ui/3d-cyber-radar) v1.0.0:
the radar detects and visualizes, this platform triages and contains.

### Added
- **Radar → SOC handoff**: the live demo accepts a suspicious event exported
  by 3D Cyber Radar (`?radar_event=<base64url JSON>`, size-capped and
  field-validated in the browser; `src/radar_import.py` does the same for
  Python). The imported event is triaged first and labelled as radar-sourced.
  Example payload: `sample_data/radar_event.json` — the same JSON shape the
  dashboard log upload already accepts.
- **Docker, one command**: `docker compose up --build` runs the safe
  synthetic demo on <http://localhost:8501> (non-root, read-only filesystem,
  all capabilities dropped, `SOC_DEMO_MODE=1`, no API keys).
- **Product README**: Mermaid architecture diagram, one-platform story with
  the radar, Docker quick start, and the radar event format.
- `VERSION` file (`1.0.0`) and this changelog.

### Already in the platform (pre-1.0.0, now packaged)
- Live synthetic demo (no sign-up, no keys): enrichment → correlation →
  MITRE ATT&CK → simulated SOAR blocklist, Sigma/YARA detection export,
  ATT&CK heatmap, purple-team simulator, labeled evaluation set with a
  precision/recall gate, and worked case studies.
- Full pipeline for local use: Gemini structured triage, AbuseIPDB
  enrichment with offline mock fallback, stateful SQLite correlation,
  Windows endpoint sensor, JSON/CSV log upload, Markdown incident reports.

### Release note
- v1.0.0 is documented in this changelog. A GitHub Release/tag for `v1.0.0`
  still needs to be created by the maintainer: the automation used for this
  release cannot create GitHub releases, so no release object was published.
