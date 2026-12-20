# 🛡️ AI SOC Triage & Autonomous SOAR Platform

[![Live Demo](https://img.shields.io/badge/▶_Live_Demo-ai--soc--triage--agent.vercel.app-00f0ff?style=for-the-badge)](https://ai-soc-triage-agent.vercel.app)
[![Deploy demo to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/shakeddadon6-ui/ai-soc-triage-agent)

![Animated synthetic demo](docs/demo.svg)

> 🧪 **Live synthetic demo — no sign-up, no API keys:**
> **<https://ai-soc-triage-agent.vercel.app>** runs the full triage workflow
> (enrichment → correlation → MITRE ATT&CK → SOAR blocklist) in your browser
> over fictional events with RFC 5737 documentation IPs. Nothing real is
> shown, sent, or stored. The same demo runs locally with zero keys:
> `streamlit run demo_app.py` (see [Demo Mode](#-demo-mode-no-api-keys)).

An end-to-end Security Operations Center (SOC) alert triage, stateful
correlation, and incident response platform built in Python. It is designed to
reduce Tier-1/Tier-2 alert fatigue by combining live endpoint telemetry,
dynamic log parsing, Threat Intelligence enrichment, historical attack
correlation, structured LLM reasoning, and automated firewall containment.

## 🖥️ Dashboard Preview

### Alert Triage, Live Endpoint Sensor & MITRE ATT&CK Mapping
![AI SOC Triage Dashboard Overview](docs/dashboard_overview.png)

### Incident Investigation, SOAR Containment & Active Firewall Blocklist
![SOAR Investigation and Firewall Blocklist](docs/soar_investigation.png)

## 🏗️ System Architecture & Pipeline

```text
[ Windows Event Viewer ] ──┐
[ CSV / JSON Log Upload ] ─┼─► [ Pydantic Normalization ] ─► [ Threat Intel (AbuseIPDB) ]
[ Sample Telemetry ] ──────┘                                            │
                                                                        ▼
[ CISO Incident Report ] ◄── [ SOAR Firewall Blocklist ] ◄── [ Gemini Structured Triage ] ◄── [ Stateful SQLite Correlation ]
```

For each event the pipeline:

1. **Normalizes** the raw log into a validated `RawSecurityLog` (Pydantic).
2. **Enriches** the source IP with AbuseIPDB threat intelligence
   (`src/threat_intel.py`). Internal IPs short-circuit as `INTERNAL`; without
   an AbuseIPDB key a small built-in mock dataset is used so the demo still
   runs offline.
3. **Correlates** against previously analyzed alerts in SQLite
   (`src/correlation_engine.py`): repeat source IPs and impossible-travel /
   geo anomalies for the same user are surfaced as context.
4. **Triages** with Google Gemini using a structured response schema
   (`src/triage_engine.py`), producing a verdict, severity, MITRE ATT&CK
   tactic/technique mapping, analyst summary, recommended action, and
   confidence score.
5. **Contains**: a Critical True Positive from a public IP is automatically
   appended to the local SOAR blocklist (`firewall_blocklist.txt`, generated
   at runtime and git-ignored), and the alert status is updated in the DB.
6. **Reports**: any alert can be exported as a Markdown incident report from
   the dashboard (`src/report_generator.py`).

Already-processed event IDs are skipped, so re-running the pipeline is
idempotent.

## ✨ Features

- **Streamlit dashboard** (`dashboard.py`) — metrics, alert table, incident
  investigation view, manual SOAR block / close-as-benign actions, and
  Markdown report download.
- **Live Windows endpoint sensor** (`src/windows_collector.py`) — collects
  recent Windows Event Viewer events via PowerShell (Security log when run as
  Administrator, otherwise System/Application) and feeds them into triage.
- **Log upload** (`src/log_parser.py`) — JSON or CSV uploads with flexible
  column aliases (`src_ip`, `dst_host`, `username`, `type`, `message`, …) and
  sensible defaults for missing fields.
- **Threat intelligence** (`src/threat_intel.py`) — AbuseIPDB reputation,
  country, ISP, and report count, with an offline mock fallback.
- **Stateful correlation** (`src/correlation_engine.py`) — repeat-IP and
  impossible-travel detection over the local alert history.
- **Structured AI triage** (`src/triage_engine.py`) — Gemini with a Pydantic
  response schema, MITRE ATT&CK mapping, and retry/backoff on API
  rate-limit/unavailable responses.
- **SOAR containment** (`main.py`) — auto-block of Critical True Positives
  from public IPs; private/loopback addresses are never blocked.
- **Sample data** (`sample_data/`) — ready-made JSON/CSV events for a demo run.
- **Detection-as-code export** (`src/detection_export.py`) — turn any triaged
  alert into deterministic Sigma + YARA rules (status `test`), with
  attacker-controlled text escaped and credential-looking values redacted.
  The live demo offers the same export per alert.
- **MITRE ATT&CK heatmap** (`src/mitre_heatmap.py`) — tactic × technique
  coverage matrix with counts and worst severity per cell, rendered in the
  live demo and available as Markdown/HTML for dashboards and reports.
- **Purple-team simulator** (`src/purple_team.py`) — three scripted synthetic
  kill-chains scored against triage (detected / missed, honest gaps),
  playable in the live demo.
- **Labeled evaluation set** (`sample_data/labeled_alerts.json`,
  `src/evaluation.py`) — 54 hand-labeled synthetic alerts; CI gates the
  offline heuristic at precision ≥ 0.85 and recall ≥ 0.85 (currently
  ≈0.90 / ≈0.93). Worked investigations live in
  [`docs/case-studies/`](docs/case-studies/).

## 🚀 Getting Started

### Prerequisites

- Python 3.11+
- A Google Gemini API key (required for live AI triage; **not** required for
  the synthetic demo mode)
- Optional: an AbuseIPDB API key (live threat intel; a mock fallback is used
  without one)
- Optional: Windows + PowerShell for the live endpoint sensor (the rest of
  the platform runs anywhere)

### Install

```bash
git clone https://github.com/shakeddadon6-ui/ai-soc-triage-agent.git
cd ai-soc-triage-agent
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # then fill in your own keys locally
```

### Configuration

Set these in your local `.env` file (never commit a filled-in `.env`):

| Variable | Required | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | For live AI triage | Google Gemini key used by the triage engine; without it, offline demo mode runs automatically |
| `ABUSEIPDB_API_KEY` | No | Live AbuseIPDB lookups; without it, built-in mock intel is used |
| `SOC_DEMO_MODE` | No | `1` forces the offline synthetic demo (no Gemini/AbuseIPDB network calls) even if keys exist |

### Run the CLI pipeline (sample data)

```bash
python main.py
```

This loads `sample_data/security_logs.json`, enriches and triages each event,
stores results in `soc_alerts.db` (SQLite, created automatically), and
auto-blocks any Critical True Positive from a public IP into
`firewall_blocklist.txt`.

### Run the dashboard

```bash
streamlit run dashboard.py
```

Then open the URL Streamlit prints (default <http://localhost:8501>). From the
sidebar you can collect live Windows events, upload a JSON/CSV log file, run
the sample logs, or reset the database and blocklist.

### Upload format

JSON (object or array of objects) or CSV with any of these fields — aliases in
parentheses are also accepted:

`event_id`, `timestamp`, `source_ip` (`src_ip`), `destination_host`
(`dst_host`, `host`), `user` (`username`), `event_type` (`type`),
`raw_message` (`message`), `failed_attempts`.

Missing fields get defaults (generated event ID, current UTC timestamp,
`0.0.0.0`, `unknown-host`, …). See `sample_data/test_upload.csv` and
`sample_data/correlation_test.csv` for examples.

## 🧪 Demo Mode (no API keys)

Demo mode is a safe, publishable showcase of the platform:

- **Synthetic data only** (`src/demo_data.py`) — invented events whose external
  IPs come from the RFC 5737 documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`), never routed on the public internet.
  Threat intel is fictional and served from memory.
- **Offline heuristic triage** (`src/demo_triage.py`) — deterministic
  analyst-style rules (failed-attempt volume, abuse score, encoded-PowerShell
  and DNS-tunneling patterns, correlation escalation) returning the same
  `TriageResult` schema as the Gemini engine, clearly labelled
  `[Demo heuristic — no LLM]`. No network calls are made, even if an
  AbuseIPDB key is present.
- **Auto-enabled** when `GEMINI_API_KEY` is unset, or forced with
  `SOC_DEMO_MODE=1`. The dashboard then hides the Windows sensor and log
  upload, and SOAR blocks of synthetic IPs are written as `DEMO-SIMULATED`.

Ways to run/host it:

| Option | How |
|---|---|
| 🌐 Live static demo | <https://ai-soc-triage-agent.vercel.app> (source: `demo/`, deployed from this repo on Vercel) |
| Streamlit demo app | `pip install -r requirements-demo.txt && streamlit run demo_app.py` — in-memory only, no DB/file writes |
| Render (free) | One-click via `render.yaml` (button at the top); sets `SOC_DEMO_MODE=1`, no secrets |
| Streamlit Community Cloud | New app → this repo → main file `demo_app.py`, requirements `requirements-demo.txt` |
| CLI / dashboard | `python main.py` or `streamlit run dashboard.py` with no `.env` keys |

## 🗂️ Project Structure

```text
.
├── main.py                     # CLI pipeline + SOAR blocklist enforcement
├── dashboard.py                # Streamlit SOC dashboard
├── demo_app.py                 # Public synthetic demo (Streamlit, in-memory)
├── demo/                       # Static live demo deployed on Vercel
├── render.yaml                 # One-click free demo deploy (Render)
├── requirements.txt
├── .env.example                # GEMINI_API_KEY / ABUSEIPDB_API_KEY placeholders
├── sample_data/                # Demo JSON/CSV security events
├── docs/                       # Dashboard screenshots
├── tests/                      # Unit tests (no API keys needed)
└── src/
    ├── models.py               # Pydantic schemas (log, intel, triage result)
    ├── log_parser.py           # JSON/CSV upload parsing + normalization
    ├── threat_intel.py         # AbuseIPDB enrichment + offline mock fallback
    ├── correlation_engine.py   # Repeat-IP / impossible-travel correlation
    ├── triage_engine.py        # Gemini structured triage + MITRE mapping
    ├── demo_data.py            # Synthetic events + fictional intel (RFC 5737)
    ├── demo_triage.py          # Offline heuristic triage for demo mode
    ├── detection_export.py     # Sigma/YARA export from a triaged alert
    ├── mitre_heatmap.py        # ATT&CK tactic×technique coverage heatmap
    ├── purple_team.py          # Scripted attack scenarios vs. triage
    ├── evaluation.py           # Precision/recall on the labeled dataset
    ├── database.py             # SQLite persistence for analyzed alerts
    ├── report_generator.py     # Markdown incident reports
    └── windows_collector.py    # Live Windows Event Viewer collector
```

## 🧪 Tests & CI

Unit tests cover the core modules — models, threat-intel fallback, database,
correlation, log parsing, report generation, SOAR blocking, and demo mode
(synthetic-data safety, offline guarantees, expected verdicts), Sigma/YARA
export (including injection-safety), the MITRE heatmap, purple-team
coverage, and a precision/recall gate over 54 labeled synthetic alerts — and run
**without any API keys** (the Gemini call itself is not exercised):

```bash
python -m unittest discover -s tests -v
```

GitHub Actions (`.github/workflows/ci.yml`) runs the same suite on every push
and pull request.

## 🔒 Security Notes & Limitations

- API keys live only in a local `.env`, which is git-ignored. The generated
  `soc_alerts.db` and `firewall_blocklist.txt` are also git-ignored — they
  contain operational data from your environment.
- `firewall_blocklist.txt` is a local containment list produced by the SOAR
  logic; wiring it into an actual firewall/EDR is left to the operator.
- Without an AbuseIPDB key, threat intel comes from a small built-in mock
  dataset — fine for demos, not for real decisions.
- Demo mode never touches the network or real telemetry, and its verdicts are
  heuristic illustrations, not AI analysis.
- AI verdicts are decision support for an analyst, not a replacement for one:
  review Critical findings before acting on them outside this demo.
