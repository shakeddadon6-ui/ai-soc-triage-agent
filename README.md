# 🛡️ AI SOC Triage & Autonomous SOAR Platform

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

## 🚀 Getting Started

### Prerequisites

- Python 3.11+
- A Google Gemini API key (required for AI triage)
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
| `GEMINI_API_KEY` | Yes | Google Gemini key used by the triage engine |
| `ABUSEIPDB_API_KEY` | No | Live AbuseIPDB lookups; without it, built-in mock intel is used |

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

## 🗂️ Project Structure

```text
.
├── main.py                     # CLI pipeline + SOAR blocklist enforcement
├── dashboard.py                # Streamlit SOC dashboard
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
    ├── database.py             # SQLite persistence for analyzed alerts
    ├── report_generator.py     # Markdown incident reports
    └── windows_collector.py    # Live Windows Event Viewer collector
```

## 🧪 Tests & CI

Unit tests cover the core modules — models, threat-intel fallback, database,
correlation, log parsing, report generation, and SOAR blocking — and run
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
- AI verdicts are decision support for an analyst, not a replacement for one:
  review Critical findings before acting on them outside this demo.
