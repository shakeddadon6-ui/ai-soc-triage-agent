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

## 🧩 One platform: Radar → SOC Triage (v1.1.0)

This is the **triage & containment** half of a two-part security platform.
[**3D Cyber Radar**](https://github.com/shakeddadon6-ui/3d-cyber-radar)
([live demo](https://3d-cyber-radar.vercel.app)) is the **detection** half:
it visualizes network connections on a 3D globe, scores each one with
explainable risk factors, and exports any suspicious connection in exactly
the JSON format this platform ingests. In the radar demo, **"Send top threat
to SOC Triage"** (or the per-row **→ SOC** button) opens this demo with the
event attached — it is validated in the browser and triaged first, labelled
*Imported from 3D Cyber Radar*. **Export SOC JSON** downloads the same events
as a file the dashboard log upload accepts as-is
(example: [`sample_data/radar_event.json`](sample_data/radar_event.json),
Python side: `src/radar_import.py`).

```mermaid
flowchart LR
    subgraph Radar["🌐 3D Cyber Radar — detection"]
        T["Socket telemetry / synthetic demo"] --> R["Explainable risk score 0-100"]
        R --> X["SOC event export (JSON)"]
    end
    subgraph SOC["🛡️ AI SOC Triage — triage & containment"]
        N["Normalize + validate"] --> E["Threat-intel enrichment"]
        E --> C["Stateful correlation"]
        C --> A["AI / demo-heuristic triage<br/>MITRE ATT&CK mapping"]
        A --> B["SOAR blocklist + Sigma/YARA export"]
    end
    X -->|"radar_event handoff / JSON upload"| N
```

| | 3D Cyber Radar | AI SOC Triage (this repo) |
|---|---|---|
| Role | Detect & visualize | Triage, correlate, contain |
| Live demo | <https://3d-cyber-radar.vercel.app> | <https://ai-soc-triage-agent.vercel.app> |
| One-command run | `docker compose up --build` → :8000 | `docker compose up --build` → :8501 |
| Version | 1.1.0 | 1.1.0 ([CHANGELOG](CHANGELOG.md)) |

### 🐳 Run with Docker (one command, safe demo by default)

```bash
docker compose up --build        # then open http://localhost:8501
```

No API keys and no `.env` needed: the image runs the synthetic demo
(`SOC_DEMO_MODE=1`, RFC 5737 documentation IPs, offline heuristic) as a
non-root user with a read-only filesystem and all Linux capabilities
dropped. The full Gemini/AbuseIPDB pipeline stays a local, opt-in run
(see Getting Started) — secrets are never baked into the image.

### Radar event format (what the SOC ingests)

```json
[{
  "event_id": "RADAR-203.0.113.42-4444",
  "timestamp": "2026-12-20T09:00:00Z",
  "source_ip": "203.0.113.42",
  "destination_host": "demo-node",
  "user": "radar-sensor",
  "event_type": "RADAR_C2_CONNECTION",
  "raw_message": "3D Cyber Radar flagged demo-tor-probe -> 203.0.113.42:4444 (ESTABLISHED). Radar risk score 100/100.",
  "failed_attempts": 0,
  "abuse": 100,
  "risk_score": 100,
  "source": "3d-cyber-radar"
}]
```

The first eight fields are the standard `RawSecurityLog` upload shape;
`abuse`/`risk_score` carry the radar's explainable score into triage.
The demo accepts one UTF-8 JSON object in a base64url `radar_event` query
parameter (up to 4,096 encoded characters). Use synthetic data only. URLs can
appear in browser history and server logs. Both radar importers validate the
whole source address before display cleanup. Invalid or scoped addresses use
the placeholder `0.0.0.0`. Missing, null or empty `abuse` falls back to
`risk_score`. An explicit zero wins. Scores are truncated and clamped to 0–100.

Run the offline handoff checks from the repository root with Python dependencies
installed and Node.js 24 available.

```sh
python -m unittest discover -s tests -p test_radar_import.py
node --test tests/test_radar_import_js.mjs
```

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

```mermaid
flowchart TD
    IN["Windows events / CSV+JSON upload / Radar export / sample data"] --> NORM["Pydantic normalization"]
    NORM --> TI["Threat intel (AbuseIPDB or offline mock)"]
    TI --> CORR["SQLite correlation: repeat IP, impossible travel"]
    CORR --> TRIAGE["Gemini structured triage<br/>(demo: offline heuristic)"]
    TRIAGE --> MITRE["MITRE ATT&CK mapping"]
    MITRE --> SOAR["SOAR blocklist"]
    MITRE --> OUT["Incident report · Sigma/YARA · heatmap"]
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
- **Human approval gate + signed audit ledger** (`src/approval_gate.py`) —
  with `SOC_REQUIRE_APPROVAL=1`, containment is never executed by the
  automation alone: a named human must explicitly approve each action, and
  every request/approval/execution/rollback is appended to a hash-chained
  ledger signed with HMAC-SHA256 (key from `SOC_AUDIT_HMAC_KEY` env only;
  no key = fail-closed, nothing is blocked). See
  [Approval gate](#-human-approval-gate--audit-ledger).
- **Detection pack** (`detections/`) — 10 Sigma rules (MITRE ATT&CK tags,
  `falsepositives` on every rule) with labeled attack/benign test events
  and a false-positive measurement harness. See
  [Detection pack](#-detection-pack-sigma).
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
├── Dockerfile / docker-compose.yml  # One-command safe demo (see above)
├── CHANGELOG.md / VERSION      # Release history (v1.1.0)
├── requirements.txt
├── .env.example                # GEMINI_API_KEY / ABUSEIPDB_API_KEY placeholders
├── sample_data/                # Demo JSON/CSV security events
├── detections/                 # Sigma detection pack + labeled test events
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
    ├── radar_import.py         # Validate 3D Cyber Radar event handoffs
    ├── detection_export.py     # Sigma/YARA export from a triaged alert
    ├── mitre_heatmap.py        # ATT&CK tactic×technique coverage heatmap
    ├── purple_team.py          # Scripted attack scenarios vs. triage
    ├── evaluation.py           # Precision/recall on the labeled dataset
    ├── database.py             # SQLite persistence for analyzed alerts
    ├── report_generator.py     # Markdown incident reports
    ├── windows_collector.py    # Live Windows Event Viewer collector
    ├── approval_gate.py        # Human approval gate + HMAC audit ledger
    └── detection_pack.py       # Sigma pack loader/evaluator + FP measurement
```

## 🧪 Tests & CI

Unit tests cover the core modules — models, threat-intel fallback, database,
correlation, log parsing, report generation, SOAR blocking, and demo mode
(synthetic-data safety, offline guarantees, expected verdicts), Sigma/YARA
export (including injection-safety), the MITRE heatmap, purple-team
coverage, the approval gate (fail-closed without an HMAC key, hash-chain/HMAC tamper detection, rollback), the Sigma detection pack (zero false positives on labeled benign events), and a precision/recall gate over 54 labeled synthetic alerts — and run
**without any API keys** (the Gemini call itself is not exercised):

```bash
python -m unittest discover -s tests -v
```

GitHub Actions (`.github/workflows/ci.yml`) runs the same suite on every push
and pull request.

## 🔐 Human Approval Gate & Audit Ledger

Auto-blocking is convenient in a demo and dangerous in production. With
`SOC_REQUIRE_APPROVAL=1` the SOAR containment in `main.py` routes through
`src/approval_gate.py` instead:

1. **Request** — triage requests a containment action (e.g. `block_ip`).
2. **Explicit human approval** — a named approver must approve; anonymous
   or automatic approval is rejected. In an interactive terminal the
   operator is prompted to type their name (empty input denies); in
   non-interactive runs the request stays **pending** and nothing executes.
3. **Execute** — only an approved action runs; executing a pending/denied
   action is refused and the refusal itself is audited.
4. **Rollback** — an executed block can be rolled back by a named operator
   with a reason; the blocklist line is removed and the rollback recorded.

Every step is appended to an audit ledger (`audit_ledger.jsonl`,
git-ignored). Each record contains the SHA-256 hash of the previous
record (hash chain) and an HMAC-SHA256 signature over its own hash, so
editing, deleting or reordering history is detectable via
`AuditLedger.verify()`. Gate state is rebuilt by replaying the ledger,
so pending actions survive restarts.

The HMAC key comes **only** from the `SOC_AUDIT_HMAC_KEY` environment
variable — never from code, never logged, never written to the ledger.
Without a key the gate **fails closed**: it refuses to open and no
containment happens. Generate one locally and keep it in your secret
manager / local `.env`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
SOC_REQUIRE_APPROVAL=1 SOC_AUDIT_HMAC_KEY=<from-your-secret-store> python main.py
```

The gate is off by default so the synthetic public demo keeps its
simulated auto-block behaviour; enable it for any real deployment.

## 🎯 Detection Pack (Sigma)

`detections/` ships 10 Sigma rules with labeled test data and a
false-positive measurement harness:

- `detections/sigma/*.yml` — rules covering encoded PowerShell
  (T1059.001), LSASS credential dumping (T1003.001), Run-key persistence
  (T1547.001), SSH brute force (T1110.001), AWS console login without MFA
  (T1078.004), shadow-copy deletion (T1490), non-standard-port C2 (T1571),
  ransom notes (T1486), certutil download (T1105) and Security log
  clearing (T1070.001). Every rule has MITRE ATT&CK tags and a
  `falsepositives` section.
- `detections/tests/*.json` — per rule, synthetic attack events that must
  fire and benign near-miss events that must not.
- `python -m detections.evaluate` — prints TP/FP/FN/TN per rule plus
  precision, recall and the benign false-positive rate, and exits
  non-zero on any false positive or missed attack (`--json` for
  machine-readable output).

The same measurement runs in the unit suite
(`tests/test_detection_pack.py`), so the existing CI fails if a rule
change introduces a false positive. Details in
[`detections/README.md`](detections/README.md).

## 🔒 Security Notes & Limitations

- API keys live only in a local `.env`, which is git-ignored. The generated
  `soc_alerts.db` and `firewall_blocklist.txt` are also git-ignored — they
  contain operational data from your environment.
- `firewall_blocklist.txt` is a local containment list produced by the SOAR
  logic; wiring it into an actual firewall/EDR is left to the operator.
- Without an AbuseIPDB key, threat intel comes from a small built-in mock
  dataset — fine for demos, not for real decisions.
- With `SOC_REQUIRE_APPROVAL=1`, containment requires explicit named human approval and a signed audit ledger; the HMAC key lives only in `SOC_AUDIT_HMAC_KEY` (environment), and without it the gate fails closed. `audit_ledger.jsonl` is git-ignored.
- Demo mode never touches the network or real telemetry, and its verdicts are
  heuristic illustrations, not AI analysis.
- AI verdicts are decision support for an analyst, not a replacement for one:
  review Critical findings before acting on them outside this demo.
## 🧪 Lab & Incident Write-ups

Beyond the triage platform, this repository documents a hands-on SOC lab and
worked investigations, so the detections behind the alerts can be built,
simulated, and reviewed end to end. The Wazuh stack was really run on the
author's Windows PC on 2026-12-20 (manager, indexer and dashboard up, 187
alerts in 24h, no endpoint agent enrolled yet — see
[`lab/REAL-RUN-2026-12-20.md`](lab/REAL-RUN-2026-12-20.md)). Write-up
events remain synthetic and lab-scoped:
documentation IP ranges, `.invalid` / `.example` domains, harmless marker
payloads, and no malware.

**SIEM lab** ([`lab/`](lab/README.md)) — a documented single-node Wazuh stack
(manager, indexer, dashboard) with localhost-only ports and environment-only
secrets, a balanced Sysmon configuration, safe malware-free attack
simulations, Wazuh + Sigma detection rules, and Microsoft Sentinel KQL
equivalents of the same detections:

- [Real run record, 2026-12-20](lab/REAL-RUN-2026-12-20.md) — full stack on a Windows PC, honest limits, next controlled alert

![Wazuh Threat Hunting evidence, 2026-12-20](lab/evidence/wazuh-threat-hunting-2026-12-20.svg)

Real Wazuh alerts feed straight back into this platform:
`src/wazuh_import.py` parses Wazuh `alerts.json` (JSONL or array) into the
triage ingest shape, preserving rule id/level, severity and MITRE mapping
(sample: [`sample_data/wazuh_alerts.jsonl`](sample_data/wazuh_alerts.jsonl),
mirroring the recorded brute-force run). SIEM detects → SOC triages.
- [Lab guide & architecture](lab/README.md) — mermaid diagram, run/teardown, safety rules
- [Docker Compose stack](lab/docker-compose.yml) · [Sysmon configuration](lab/sysmonconfig.xml)
- [Controlled attack simulation](lab/attack-simulation.md) — brute-force, PowerShell, and phishing shapes without malware
- [Detection rules (Wazuh + Sigma)](lab/detection-rules.md) · [Sentinel KQL](lab/sentinel-kql.md)
- [Evidence pack — controlled run](lab/evidence/README.md) — replayable Evidence Explorer, sanitized telemetry/alerts, FP tuning, measurement

**Incident write-ups** ([`docs/incidents/`](docs/incidents/)) — full analyst
investigations built on the lab simulations, each with summary, timeline,
labelled synthetic evidence, IOCs, MITRE ATT&CK mapping, verdict,
containment, escalation criteria, and lessons learned:

1. [Brute force against a lab account](docs/incidents/01-brute-force.md) — failure burst, then success (T1110.001 → T1078)
2. [Suspicious encoded PowerShell](docs/incidents/02-suspicious-powershell.md) — flags detect, decode decides (T1059.001 / T1027)
3. [Phishing-shaped delivery and execution](docs/incidents/03-phishing.md) — headers, file drop, shell, DNS (T1566 / T1204.002)
